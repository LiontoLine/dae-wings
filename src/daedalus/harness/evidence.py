"""Source provenance, Obsidian URI resolution, and draft evidence auditing for Dae-Wings.

Separates dated, cited project facts (`sources/` & authorized read-only Markdown notes)
from mutable drafts (`drafts/`) and revocable user style preferences (`PersonalMemoryStore`).
All operations are strictly local, deterministic, zero-dependency, and symlink/traversal safe.
"""

from __future__ import annotations

import codecs
import email.policy
import hashlib
import html as _html
import io
import json
import os
import re
import sqlite3
import stat
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from contextlib import suppress
from datetime import UTC, datetime
from email.errors import MessageError
from email.message import Message
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote

from daedalus.errors import BoundaryViolation, DaedalusError
from daedalus.infrastructure.blob_store import validate_storage_path
from daedalus.infrastructure.fs_atomic import atomic_json
from daedalus.infrastructure.redact import redact_text
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any, normalize_path
from daedalus.security.outbound import SecretInPayload, scan_text

MAX_SOURCE_UPLOAD_BYTES = 512_000
MAX_SOURCES_PER_BATCH = 20
CHUNK_THRESHOLD_BYTES = 524_288  # 512 KiB
CHUNK_MAX_BYTES = 65_536  # 64 KiB
MAX_OOXML_ARCHIVE_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_OOXML_ENTRIES = 500
MAX_OOXML_ENTRY_UNCOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MB
MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MB
MAX_OOXML_RATIO_TRIGGER_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_OOXML_COMPRESSION_RATIO = 100.0
MAX_XLSX_COLS = 512
MAX_XLSX_ROWS = 50_000
MAX_XLSX_CELLS = 200_000
MAX_XLSX_SHARED_STRINGS = 200_000
MAX_TEXT_EXTRACT_BYTES = 16 * 1024 * 1024  # 16 MB

_OOXML_SUFFIXES = frozenset({".docx", ".xlsx", ".pptx"})
_RICH_SOURCE_SUFFIXES = frozenset({".docx", ".xlsx", ".pptx", ".eml", ".srt"})

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".obsidian",
        ".trash",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".service",
        ".demo_sandbox",
        ".dots_snapshots",
        ".dots_pending",
    }
)
_SOURCE_SUFFIXES = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".csv",
        ".tsv",
        ".json",
        ".yaml",
        ".yml",
        ".log",
        ".rst",
        ".docx",
        ".xlsx",
        ".pptx",
        ".eml",
        ".srt",
    }
)
_DISALLOWED_SOURCE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".env"})

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_TAG_RE = re.compile(r"(?:^|[\s,(（])#([A-Za-z0-9_\-\u4e00-\u9fff/]{1,40})")
_TASK_RE = re.compile(r"^\s*[-*+]\s+\[([ xX])\]\s+(.+?)\s*$")
_UNRESOLVED_MARKER_RE = re.compile(r"(?:未明确|待确认|待定|待明确|待补充|待拍板|\bTBD\b|\bTODO\b|\?\?\?)", re.IGNORECASE)
_HAS_OWNER_RE = re.compile(
    r"(?:负责人|责任人|跟进人|Owner)\s*[:：]\s*(?!未明确|待确认|待定|待明确|TBD|无\b|未知)[^\s，,）)》】;；]+",
    re.IGNORECASE,
)
_HAS_DUE_RE = re.compile(
    r"(?:(?:截止|日期|时间|Due|Deadline|DDL)\s*[:：]?\s*(?!未明确|待确认|待定|TBD)"
    r"(?:(?:\d{4}[-/年])?\d{1,2}[-/月]\d{1,2}[日号]?|(?:本|下)?周[一二三四五六日天]|明天|后天|Q[1-4])"
    r"|\b20\d{2}-\d{2}-\d{2}\b)",
    re.IGNORECASE,
)
_BULLET_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+(?:\[[ xX]\]\s+)?(.+?)\s*$")
_CITE_RE = re.compile(r"(?<!\\)\[(?:来源|Source)\s*[:：]\s*([^\]\r\n]*)\]")
_FACT_HEADING_HINTS = (
    "已决定",
    "决定",
    "决策",
    "结论",
    "核心产出",
    "本周产出",
    "已完成",
    "进展",
    "行动项",
    "待办",
    "待确认",
    "风险",
    "交付",
    "summary",
    "decision",
    "action",
    "deliverable",
)


class SourceEvidenceError(DaedalusError):
    code = "source_evidence_error"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_utf8_exact(path: Path) -> str:
    """Read raw UTF-8 bytes verbatim (preserving CRLF) so hashes match across OSes."""
    raw = path.read_bytes()
    if b"\x00" in raw:
        raise SourceEvidenceError(f"检测到二进制内容，暂不支持直接作为文本读取：{path.name!r}")
    return raw.decode("utf-8", errors="replace")


def short_hash(full_sha256: str) -> str:
    return full_sha256[:8] if full_sha256 else ""


def _assert_clean_text(text: str) -> None:
    findings = scan_text(text)
    if findings:
        kinds = ", ".join(f.kind for f in findings)
        raise SecretInPayload(f"素材疑似包含明文凭据（{kinds}），已拒绝；请脱敏后再上传。")


def _check_source_name(name: str) -> None:
    _assert_clean_text(name)
    lowered = name.lower()
    if lowered.endswith(tuple(_DISALLOWED_SOURCE_SUFFIXES)) or matches_any(ALWAYS_DENIED_PATHS, lowered, case_sensitive=False):
        raise SourceEvidenceError("拒绝读取凭据或受保护路径")


# ---------------------------------------------------------------------------
# Persistent per-workspace external source taint ledger (P1-REQ-10 / P1-REQ-23)
# ---------------------------------------------------------------------------

_SOURCE_TAINT_REL = ".service/source_taint.json"
_FRONTMATTER_TAINT_RE = re.compile(r"^\s*tainted\s*:\s*true\s*$", re.IGNORECASE)


def _source_taint_path(workspace_root: Path) -> Path:
    raw_root = Path(workspace_root)
    validate_storage_path(raw_root, directory=True)
    root = raw_root.resolve()
    taint_file = root / _SOURCE_TAINT_REL
    if taint_file.parent.exists() or taint_file.parent.is_symlink():
        validate_storage_path(taint_file.parent, directory=True, within=root)
    if taint_file.exists() or taint_file.is_symlink():
        validate_storage_path(taint_file, within=root)
    return taint_file


def _load_source_taint_ledger(workspace_root: Path) -> dict[str, Any]:
    path = _source_taint_path(workspace_root)
    if not path.exists():
        return {"paths": {}, "hashes": {}}
    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise SourceEvidenceError("corrupted source taint ledger: empty file")
    raw = json.loads(raw_text)
    if not isinstance(raw, dict):
        raise SourceEvidenceError("corrupted source taint ledger: root must be a JSON object")
    if "paths" not in raw or "hashes" not in raw:
        raise SourceEvidenceError("corrupted source taint ledger: missing required 'paths' or 'hashes'")
    paths = raw.get("paths")
    hashes = raw.get("hashes")
    if not isinstance(paths, dict) or not isinstance(hashes, dict):
        raise SourceEvidenceError("corrupted source taint ledger: 'paths' and 'hashes' must be JSON objects")
    for k, v in paths.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, dict) or v.get("tainted") is not True:
            raise SourceEvidenceError("corrupted source taint ledger: invalid entry in 'paths'")
    for k, v in hashes.items():
        if not isinstance(k, str) or not k.strip() or v is not True:
            raise SourceEvidenceError("corrupted source taint ledger: invalid entry in 'hashes'")
    return {
        "paths": dict(paths),
        "hashes": dict(hashes),
    }


def mark_source_tainted(
    workspace_root: Path,
    rel_path: str,
    *,
    content_sha256: str = "",
    raw_sha256: str = "",
    origin: str = "external",
) -> None:
    """Persistently bind untrusted external provenance to a workspace source path and content digest."""
    from daedalus.harness.workspace import workspace_edit_lock

    norm_rel = normalize_path(str(rel_path or "").strip().replace("\\", "/").lstrip("/"))
    if not norm_rel:
        return
    with workspace_edit_lock:
        path = _source_taint_path(workspace_root)
        ledger = _load_source_taint_ledger(workspace_root)
        ledger["paths"][norm_rel] = {
            "tainted": True,
            "origin": str(origin or "external")[:64],
            "content_sha256": str(content_sha256 or "").lower()[:64],
            "raw_sha256": str(raw_sha256 or "").lower()[:64],
            "recorded_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for digest in (content_sha256, raw_sha256):
            clean_d = str(digest or "").strip().lower()
            if len(clean_d) == 64:
                ledger["hashes"][clean_d] = True
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_json(path, ledger)


def _content_declares_tainted_frontmatter(content: str) -> bool:
    if not content:
        return False
    lines = content.replace("\r\n", "\n").split("\n", 32)
    if not lines:
        return False
    first = lines[0].strip()
    if first == "---":
        for ln in lines[1:30]:
            if ln.strip() == "---":
                break
            if _FRONTMATTER_TAINT_RE.match(ln):
                return True
        return False
    if first.startswith("<!--") and "Cross-Mission Share Mount" in first:
        for ln in lines[1:16]:
            if "-->" in ln:
                break
            low = ln.strip().lower()
            if low.startswith("source_app:"):
                app_val = low.split(":", 1)[1].strip()
                if app_val in {"bookmarklet", "web", "inbox"}:
                    return True
    return False


def _check_evidence_deadline(deadline_mono: float | None, label: str = "取证提取") -> None:
    if deadline_mono is not None and time.monotonic() >= deadline_mono:
        from daedalus.errors import ModelTimeout

        raise ModelTimeout(f"{label}已达到墙钟期限")


def is_source_tainted(
    workspace_root: Path,
    rel_path: str = "",
    *,
    content: str = "",
    content_sha256: str = "",
    extra_paths: tuple[str, ...] | list[str] = (),
    extra_hashes: tuple[str, ...] | list[str] = (),
) -> bool:
    """Check whether a source path (union of aliases, case-insensitive) or content carries persisted external taint."""
    from daedalus.harness.workspace import workspace_edit_lock

    if _content_declares_tainted_frontmatter(content):
        return True
    try:
        with workspace_edit_lock:
            ledger = _load_source_taint_ledger(workspace_root)
    except (OSError, ValueError, BoundaryViolation, SourceEvidenceError):
        return True
    ledger_paths_cf = {normalize_path(str(k)).casefold() for k in ledger["paths"]}
    if ledger_paths_cf:
        cand_paths = [rel_path, *list(extra_paths or ())]
        for raw_p in cand_paths:
            norm_rel = normalize_path(str(raw_p or "").strip().replace("\\", "/").lstrip("/"))
            if not norm_rel:
                continue
            cf = norm_rel.casefold()
            if cf in ledger_paths_cf:
                return True
            if "/" not in cf and f"sources/{cf}" in ledger_paths_cf:
                return True
    hashes = ledger["hashes"]
    if hashes:
        all_hashes = [content_sha256, *list(extra_hashes or ())]
        for h in all_hashes:
            clean_h = str(h or "").strip().lower()
            if clean_h and clean_h in hashes:
                return True
        if content and sha256_text(content) in hashes:
            return True
    return False


def _scan_eml_message_clean(
    msg: Message,
    raw_bytes: bytes,
    *,
    deadline_mono: float | None = None,
) -> None:
    """Inspect EVERY header and EVERY MIME part (including attachments & skipped bodies) for secrets."""
    _check_evidence_deadline(deadline_mono, "EML 凭据扫描")
    _assert_clean_text(raw_bytes.decode("latin-1"))
    for hdr_name, hdr_val in msg.items():
        _check_evidence_deadline(deadline_mono, "EML 头扫描")
        _assert_clean_text(f"{hdr_name}: {hdr_val}")
    part_count = 0
    for part in msg.walk():
        _check_evidence_deadline(deadline_mono, "EML MIME 段扫描")
        part_count += 1
        if part_count > MAX_OOXML_ENTRIES:
            raise SourceEvidenceError("EML MIME 段数量超过安全上限")
        if part.is_multipart():
            continue
        fname = part.get_filename()
        if fname:
            _check_source_name(str(fname))
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            if len(payload) > MAX_TEXT_EXTRACT_BYTES:
                raise SourceEvidenceError("EML MIME 段体积超过安全上限")
            _assert_clean_text(payload.decode("latin-1"))
            with suppress(UnicodeDecodeError):
                _assert_clean_text(payload.decode("utf-8"))
            ctype = str(part.get_content_type() or "").lower()
            if ctype.startswith("text/") or ctype in {"application/json", "application/xml", "message/rfc822"}:
                try:
                    decoded = part.get_content()
                except (MessageError, LookupError, UnicodeError, ValueError, KeyError):
                    decoded = payload.decode("utf-8", errors="replace")
                if isinstance(decoded, str):
                    _assert_clean_text(decoded)
                    if ctype == "text/html":
                        _assert_clean_text(_strip_html_for_eml(decoded))
            elif fname and Path(str(fname)).suffix.lower() in _OOXML_SUFFIXES:
                _safe_read_ooxml_members(payload, filename=str(fname), scan_secrets=True, deadline_mono=deadline_mono)
            elif payload and b"\x00" in payload:
                raise SourceEvidenceError(f"EML 包含无法完整检查凭据的二进制附件：{fname or ctype!r}")
        else:
            try:
                content = part.get_content()
            except (MessageError, LookupError, UnicodeError, ValueError, KeyError):
                content = str(payload or "")
            if isinstance(content, str):
                _assert_clean_text(content)


def assert_source_bytes_clean(
    filename: str,
    raw_bytes: bytes,
    *,
    deadline_mono: float | None = None,
) -> None:
    """Validate format limits and scan ALL raw/decoded content (including hidden parts & attachments) for secrets."""
    _check_evidence_deadline(deadline_mono, "素材凭据扫描")
    _check_source_name(filename)
    suffix = Path(filename).suffix.lower()
    if suffix in _OOXML_SUFFIXES:
        _safe_read_ooxml_members(raw_bytes, filename=filename, scan_secrets=True, deadline_mono=deadline_mono)
        return
    if suffix == ".eml":
        if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
            raise SourceEvidenceError(f"EML 文件超过大小上限：{filename!r}")
        try:
            msg = BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
        except (MessageError, ValueError) as err:
            raise SourceEvidenceError(f"无法安全解析 EML 邮件：{filename!r}") from err
        _scan_eml_message_clean(msg, raw_bytes, deadline_mono=deadline_mono)
        return
    if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
        raise SourceEvidenceError(f"素材文件超过大小上限：{filename!r}")
    text = _decode_text(raw_bytes, "utf-8-sig" if suffix == ".srt" else "utf-8")
    _assert_clean_text(text)


def sanitize_source_filename(raw_name: str) -> str:
    """Return a safe flat filename for `sources/<name>`, refusing traversal and secret files."""
    raw = str(raw_name or "").replace("\\", "/").strip()
    if not raw or "\x00" in raw:
        raise SourceEvidenceError("文件名不能为空或包含非法字符")
    if "/" in raw or _WIN_DRIVE_RE.match(raw):
        raise SourceEvidenceError("素材文件名不得包含路径")
    _check_source_name(raw)
    clean = raw
    if not clean or clean in {".", ".."} or clean.startswith("."):
        raise SourceEvidenceError(f"不允许上传隐藏文件或非法文件名：{raw_name!r}")
    if ".." in clean or len(clean) > 120:
        raise SourceEvidenceError(f"文件名不合法或过长：{raw_name!r}")
    # Keep letters, digits, CJK, spaces, dashes, underscores, dots.
    clean = re.sub(r"[^\w\u4e00-\u9fff.\- ]+", "_", clean).strip()
    if not clean or clean.startswith("."):
        raise SourceEvidenceError(f"清理后的文件名无效：{raw_name!r}")
    suffix = Path(clean).suffix.lower()
    if clean != raw:
        _check_source_name(clean)
    if suffix and suffix not in _SOURCE_SUFFIXES:
        raise SourceEvidenceError(f"当前只支持受控文本/Markdown/OOXML/EML/SRT 素材，暂不支持 {suffix!r}")
    return clean


def validate_source_content(filename: str, content: str, *, allow_large: bool = False) -> str:
    """Validate size, encoding cleanliness, and absence of raw credentials."""
    if not isinstance(content, str):
        raise SourceEvidenceError("素材内容必须为 UTF-8 文本")
    if "\x00" in content:
        raise SourceEvidenceError(f"检测到二进制内容，暂不支持直接作为文本素材：{filename!r}")
    try:
        encoded = content.encode("utf-8")
    except UnicodeEncodeError as err:
        raise SourceEvidenceError("素材内容必须为 UTF-8 文本") from err
    max_bytes = MAX_TEXT_EXTRACT_BYTES if allow_large else MAX_SOURCE_UPLOAD_BYTES
    if len(encoded) > max_bytes:
        raise SourceEvidenceError(f"{filename} 超过单文件上限（{max_bytes // 1024} KB）")
    if Path(filename).suffix.lower() in _RICH_SOURCE_SUFFIXES:
        assert_source_bytes_clean(filename, encoded)
    else:
        _check_source_name(filename)
        _assert_clean_text(content)
    return content


# ---------------------------------------------------------------------------
# C05: Zero-dependency stdlib OOXML / EML / SRT extraction & Zip-bomb / XXE guards
# ---------------------------------------------------------------------------

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_XML_XXE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_XML_ENCODING_RE = re.compile(r"""^<\?xml\s+[^?]*?\bencoding\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_SLIDE_XML_RE = re.compile(r"^ppt/slides/slide([0-9]+)\.xml$", re.IGNORECASE)
_CELL_REF_RE = re.compile(r"([a-zA-Z]{1,3})([1-9][0-9]{0,6})")
_SRT_TIME_RE = re.compile(
    r"^\s*(\d{1,2}):(\d{2}):(\d{2})[,.](\d{1,3})\s*-->\s*(\d{1,2}):(\d{2}):(\d{2})[,.](\d{1,3})"
)
_DOCX_HEADING_STYLE_RE = re.compile(r"^(?:Heading|标题|Title)\s*([0-9]{0,2})$", re.IGNORECASE)
_P_ANCHOR_RE = re.compile(r"^p(\d+)$", re.IGNORECASE)
_XLSX_RANGE_ANCHOR_RE = re.compile(r"^(.+?)!r(\d+)(?:-r?(\d+))?$", re.IGNORECASE)
_SRT_ANCHOR_RE = re.compile(r"^(\d{1,2}:\d{2}:\d{2})$")
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]")
_WORD_OR_CJK_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]+")


class _SimpleHtmlToText(HTMLParser):
    """Pure stdlib HTML-to-text extractor for `.eml` HTML bodies."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "head"})
    _BLOCK_TAGS = frozenset({"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        if low in self._SKIP_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and low in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and low in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.replace("\r\n", "\n").split("\n")]
        compact = [ln for ln in lines if ln]
        return "\n".join(compact)


def _strip_html_for_eml(html_body: str) -> str:
    parser = _SimpleHtmlToText()
    parser.feed(html_body)
    parser.close()
    return parser.get_text()


def _validate_zip_member_path(name: str, *, filename: str) -> str:
    if not name or "\x00" in name:
        raise SourceEvidenceError(f"压缩包成员路径非法（空或含空字节）：{filename!r}")
    norm = name.replace("\\", "/")
    parts = norm.removesuffix("/").split("/")
    if any(p in {"", ".", ".."} or _WIN_DRIVE_RE.match(p) for p in parts):
        raise SourceEvidenceError("检测到 Zip Slip 绝对路径或路径穿越成员，已拒绝")
    return "/".join(parts)


def _decode_text(data: bytes, charset: str = "utf-8") -> str:
    try:
        text = data.decode(charset)
    except (LookupError, UnicodeError, ValueError) as err:
        raise SourceEvidenceError("无法安全解码素材内容") from err
    if "\x00" in text:
        raise SourceEvidenceError("素材包含无法安全检查的二进制内容")
    return text


def _xml_text(data: bytes) -> str:
    # Decode before looking for declarations. Never let the XML parser choose
    # another encoding after validation (including BOM-less UTF-16/32).
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        encoding = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif data.startswith(b"\0\0\0"):
        encoding = "utf-32-be"
    elif data[1:4] == b"\0\0\0":
        encoding = "utf-32-le"
    elif data.startswith(b"\0"):
        encoding = "utf-16-be"
    elif data[1:2] == b"\0":
        encoding = "utf-16-le"
    else:
        encoding = "utf-8-sig"
    text = _decode_text(data, encoding)
    if _XML_XXE_RE.search(text):
        raise SourceEvidenceError("检测到 XML DOCTYPE/ENTITY 声明（XXE 防护熔断）")
    declaration = _XML_ENCODING_RE.match(text)
    if declaration and not re.fullmatch(r"(?i)(?:utf-?(?:8|16|32)(?:be|le)?|us-ascii)", declaration[1]):
        raise SourceEvidenceError("OOXML 包含不受支持的 XML 编码")
    return text


def _safe_parse_xml(xml: str, *, member: str) -> ET.Element:
    # All XML members were decoded and declaration-checked before dispatch.
    try:
        return ET.fromstring(xml)
    except (ET.ParseError, ValueError, LookupError) as err:
        raise SourceEvidenceError(f"XML 解析失败（{member!r}）") from err


def _check_ooxml_limits(entry: int, compressed: int, total: int, compressed_total: int) -> None:
    if entry > MAX_OOXML_ENTRY_UNCOMPRESSED_BYTES:
        raise SourceEvidenceError("OOXML 单条目解压体积超过上限")
    if total > MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES:
        raise SourceEvidenceError("OOXML 累计解压体积超过上限")
    for size, packed in ((entry, compressed), (total, compressed_total)):
        if size > MAX_OOXML_RATIO_TRIGGER_BYTES and size > MAX_OOXML_COMPRESSION_RATIO * max(packed, 1):
            raise SourceEvidenceError("检测到异常压缩比（Zip-bomb 熔断）")


def _read_ooxml_entry(
    data: memoryview,
    info: zipfile.ZipInfo,
    total: int,
    compressed_total: int,
    *,
    deadline_mono: float | None = None,
) -> bytes:
    # ZipExtFile truncates to the declared file_size, so it cannot detect a
    # forged short size/CRC. Bound the inflater itself and count consumed input.
    inflater = zlib.decompressobj(-zlib.MAX_WBITS) if info.compress_type == zipfile.ZIP_DEFLATED else None
    out = bytearray()
    pos = 0
    while pos < len(data):
        _check_evidence_deadline(deadline_mono, "OOXML 解压")
        block = data[pos : pos + 65_536]
        if inflater is None:
            chunk = block
            pos += len(block)
        else:
            chunk = inflater.decompress(block, 65_536)
            pos += len(block) - len(inflater.unconsumed_tail)
            if inflater.unused_data or (inflater.eof and pos < len(data)):
                raise SourceEvidenceError("OOXML 成员含未声明的压缩数据")
        size = len(out) + len(chunk)
        _check_ooxml_limits(size, pos, total + size, compressed_total + pos)
        if size > info.file_size:
            raise SourceEvidenceError("OOXML 成员实际大小超出声明值")
        out.extend(chunk)
    if (inflater and not inflater.eof) or len(out) != info.file_size or zlib.crc32(out) != info.CRC:
        raise SourceEvidenceError("OOXML 成员大小或校验码不匹配")
    return bytes(out)


def _safe_read_ooxml_members(
    raw_bytes: bytes,
    *,
    filename: str = "",
    scan_secrets: bool = False,
    deadline_mono: float | None = None,
) -> dict[str, str]:
    """Preflight the entire directory before inflating any member, then enforce actual limits."""
    _check_evidence_deadline(deadline_mono, "OOXML 校验")
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        raise SourceEvidenceError("OOXML 载荷必须为非空字节序列")
    if len(raw_bytes) > MAX_OOXML_ARCHIVE_BYTES:
        raise SourceEvidenceError("OOXML 原始压缩包超过上限")
    members: dict[str, str] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_ENTRIES:
                raise SourceEvidenceError(f"OOXML 成员条目数超过上限（{MAX_OOXML_ENTRIES}）：{len(infos)}")
            plan: dict[str, tuple[zipfile.ZipInfo, int]] = {}
            total = packed = 0
            for info in infos:
                _check_evidence_deadline(deadline_mono, "OOXML 目录预检")
                name = _validate_zip_member_path(info.orig_filename, filename=filename)
                if name in plan or info.filename != info.orig_filename:
                    raise SourceEvidenceError("OOXML 包含重复或歧义成员")
                if stat.S_ISLNK(info.external_attr >> 16) or (info.is_dir() and info.file_size):
                    raise SourceEvidenceError("OOXML 包含链接或带数据的目录")
                if info.compress_type not in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED) or info.flag_bits & 1:
                    raise SourceEvidenceError("OOXML 不支持加密或未知压缩类型")
                total += info.file_size
                packed += info.compress_size
                _check_ooxml_limits(info.file_size, info.compress_size, total, packed)
                # Validate local headers, overlaps and filenames without reading payloads.
                with zf.open(info):
                    name_len, extra_len = struct.unpack_from("<HH", raw_bytes, info.header_offset + 26)
                    offset = info.header_offset + 30 + name_len + extra_len
                plan[name] = (info, offset)

            if scan_secrets:
                _check_evidence_deadline(deadline_mono, "OOXML 原始字节扫描")
                _assert_clean_text(raw_bytes.decode("latin-1"))
            total = packed = 0
            archive = memoryview(raw_bytes)
            for name, (info, offset) in plan.items():
                _check_evidence_deadline(deadline_mono, "OOXML 成员解析")
                if scan_secrets:
                    _check_source_name(name)
                data = _read_ooxml_entry(
                    archive[offset : offset + info.compress_size],
                    info,
                    total,
                    packed,
                    deadline_mono=deadline_mono,
                )
                total += len(data)
                packed += info.compress_size
                if info.is_dir():
                    continue
                is_xml = name.lower().endswith((".xml", ".rels", ".vml", ".svg"))
                if not is_xml and not scan_secrets:
                    continue
                text = _xml_text(data) if is_xml else _decode_text(data)
                if scan_secrets:
                    _assert_clean_text(text)
                    if is_xml:
                        # Scan raw XML, full concatenated text (catches split runs), line-separated text
                        # (prevents adjacent cells/paragraphs from gluing onto token boundaries),
                        # per-block container text (`p`/`si`/`c`), and all XML attribute values.
                        root = _safe_parse_xml(text, member=name)
                        _assert_clean_text("".join(root.itertext()))
                        _assert_clean_text("\n".join(t for t in root.itertext() if t))
                        block_texts: list[str] = []
                        attr_vals: list[str] = []
                        for el in root.iter():
                            if _local_tag(el.tag) in {"p", "si", "c", "txBody"}:
                                bt = "".join(el.itertext())
                                if bt:
                                    block_texts.append(bt)
                            if el.attrib:
                                attr_vals.extend(el.attrib.values())
                        if block_texts:
                            _assert_clean_text("\n".join(block_texts))
                        if attr_vals:
                            _assert_clean_text("\n".join(attr_vals))
                        del root
                if is_xml:
                    members[name] = text
    except (zipfile.BadZipFile, RuntimeError, OSError, ValueError, EOFError, struct.error, zlib.error) as err:
        raise SourceEvidenceError(f"无效的 OOXML/Zip 文件：{filename!r}") from err
    return members


class _TextBudget:
    """Charge UTF-8 expansion before materializing sparse rows and repeated strings."""

    def __init__(self, *, deadline_mono: float | None = None) -> None:
        self.remaining = MAX_TEXT_EXTRACT_BYTES
        self._deadline_mono = deadline_mono
        self._ops = 0

    def charge(self, size: int) -> None:
        self._ops += 1
        if self._deadline_mono is not None and (self._ops & 63) == 0:
            _check_evidence_deadline(self._deadline_mono, "格式文本提取")
        self.remaining -= size
        if self.remaining < 0:
            raise SourceEvidenceError("规范化文本超过提取上限")


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def extract_docx_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "document.docx",
    scan_secrets: bool = True,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Extract normalized Markdown text and deterministic anchors from a `.docx` archive."""
    _check_evidence_deadline(deadline_mono, "DOCX 提取")
    budget = _TextBudget(deadline_mono=deadline_mono)
    if scan_secrets:
        _check_source_name(filename)
    members = _safe_read_ooxml_members(raw_bytes, filename=filename, scan_secrets=scan_secrets, deadline_mono=deadline_mono)
    doc_xml = members.get("word/document.xml")
    if doc_xml is None:
        raise SourceEvidenceError(f"缺少 word/document.xml，不是有效的 .docx 文档：{filename!r}")
    root = _safe_parse_xml(doc_xml, member="word/document.xml")
    body = None
    for child in root:
        if _local_tag(child.tag) == "body":
            body = child
            break
    if body is None:
        body = root

    paragraphs: list[tuple[int, str]] = []  # (heading_level_or_0, text)
    table_blocks: list[list[list[str]]] = []
    ordered_blocks: list[tuple[str, Any]] = []

    def _paragraph_text(p_el: ET.Element) -> str:
        chunks: list[str] = []
        for elem in p_el.iter():
            lt = _local_tag(elem.tag)
            if lt == "t" and elem.text:
                budget.charge(len(elem.text.encode("utf-8")))
                chunks.append(elem.text)
            elif lt == "tab":
                chunks.append("\t")
            elif lt == "br":
                chunks.append("\n")
        return "".join(chunks).strip()

    def _paragraph_heading_level(p_el: ET.Element) -> int:
        for child in p_el:
            if _local_tag(child.tag) == "pPr":
                for prop in child:
                    if _local_tag(prop.tag) == "pStyle":
                        for k, v in prop.attrib.items():
                            if _local_tag(k) == "val":
                                m = _DOCX_HEADING_STYLE_RE.match(v.strip())
                                if m:
                                    lvl_str = m.group(1)
                                    return max(1, min(int(lvl_str), 6)) if lvl_str.isdigit() else 1
        return 0

    for child in body:
        lt = _local_tag(child.tag)
        if lt == "p":
            txt = _paragraph_text(child)
            if txt:
                lvl = _paragraph_heading_level(child)
                paragraphs.append((lvl, txt))
                ordered_blocks.append(("p", (lvl, txt, len(paragraphs))))
        elif lt == "tbl":
            rows: list[list[str]] = []
            for tr in child:
                if _local_tag(tr.tag) != "tr":
                    continue
                row_cells: list[str] = []
                for tc in tr:
                    if _local_tag(tc.tag) != "tc":
                        continue
                    cell_parts = [_paragraph_text(p) for p in tc if _local_tag(p.tag) == "p"]
                    row_cells.append(" ".join(p for p in cell_parts if p).replace("|", "\\|"))
                if any(row_cells):
                    rows.append(row_cells)
            if rows:
                table_blocks.append(rows)
                ordered_blocks.append(("tbl", rows))

    has_headings = any(lvl > 0 for lvl, _ in paragraphs)
    headings_out: list[str] = []
    lines: list[str] = []
    for kind, payload in ordered_blocks:
        if kind == "p":
            lvl, txt, p_idx = payload
            if lvl > 0:
                prefix = "#" * lvl
                headings_out.append(txt[:160])
                lines.append(f"{prefix} {txt}")
                lines.append("")
            else:
                if not has_headings:
                    anchor = f"P{p_idx}"
                    headings_out.append(anchor)
                    lines.append(f"## {anchor}")
                lines.append(txt)
                lines.append("")
        elif kind == "tbl":
            rows = payload
            width = max(len(r) for r in rows)
            norm_rows = [r + [""] * (width - len(r)) for r in rows]
            lines.append("| " + " | ".join(norm_rows[0]) + " |")
            lines.append("| " + " | ".join("---" for _ in range(width)) + " |")
            for r in norm_rows[1:]:
                lines.append("| " + " | ".join(r) + " |")
            lines.append("")

    text = "\n".join(lines).strip()
    if scan_secrets:
        _assert_clean_text(text)
    return {
        "format": "docx",
        "text": text,
        "metadata": {
            "headings": headings_out,
            "paragraphs_count": len(paragraphs),
            "tables_count": len(table_blocks),
        },
    }


def _col_letters_to_index(ref: str) -> int:
    m = _CELL_REF_RE.fullmatch(ref.strip())
    if not m:
        raise SourceEvidenceError(f"XLSX 单元格坐标非法：{ref!r}")
    letters = m.group(1).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    col_idx = idx - 1
    if col_idx < 0 or col_idx >= MAX_XLSX_COLS:
        raise SourceEvidenceError(f"XLSX 工作表列坐标超过安全上限（{MAX_XLSX_COLS} 列）：{ref!r}")
    return col_idx


def extract_xlsx_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "workbook.xlsx",
    scan_secrets: bool = True,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Extract normalized Markdown text and sheet/row anchors from an `.xlsx` archive."""
    _check_evidence_deadline(deadline_mono, "XLSX 提取")
    budget = _TextBudget(deadline_mono=deadline_mono)
    if scan_secrets:
        _check_source_name(filename)
    members = _safe_read_ooxml_members(raw_bytes, filename=filename, scan_secrets=scan_secrets, deadline_mono=deadline_mono)
    wb_xml = members.get("xl/workbook.xml")
    if wb_xml is None:
        raise SourceEvidenceError(f"缺少 xl/workbook.xml，不是有效的 .xlsx 文档：{filename!r}")

    shared_strings: list[str] = []
    ss_xml = members.get("xl/sharedStrings.xml")
    if ss_xml is not None:
        ss_root = _safe_parse_xml(ss_xml, member="xl/sharedStrings.xml")
        ss_budget = _TextBudget(deadline_mono=deadline_mono)
        for si in ss_root:
            if _local_tag(si.tag) != "si":
                continue
            if len(shared_strings) >= MAX_XLSX_SHARED_STRINGS:
                raise SourceEvidenceError("XLSX 共享字符串数量超过安全上限")
            parts = [el.text for el in si.iter() if _local_tag(el.tag) == "t" and el.text]
            joined = "".join(parts)
            ss_budget.charge(len(joined.encode("utf-8")) + 1)
            shared_strings.append(joined)

    rels_map: dict[str, str] = {}
    rels_xml = members.get("xl/_rels/workbook.xml.rels")
    if rels_xml is not None:
        rels_root = _safe_parse_xml(rels_xml, member="xl/_rels/workbook.xml.rels")
        for rel in rels_root:
            if _local_tag(rel.tag) != "Relationship":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "").lstrip("/").removeprefix("./")
            if rid and target:
                if not target.startswith("xl/"):
                    target = f"xl/{target}"
                rels_map[rid] = target

    wb_root = _safe_parse_xml(wb_xml, member="xl/workbook.xml")
    sheet_defs: list[tuple[str, str]] = []
    sheet_idx = 0
    for el in wb_root.iter():
        if _local_tag(el.tag) != "sheet":
            continue
        sheet_idx += 1
        name = el.attrib.get("name", f"Sheet{sheet_idx}").strip() or f"Sheet{sheet_idx}"
        rid = ""
        for k, v in el.attrib.items():
            if _local_tag(k) == "id":
                rid = v
                break
        target = rels_map.get(rid, f"xl/worksheets/sheet{sheet_idx}.xml")
        sheet_defs.append((name, target))

    sheets_out: list[str] = []
    row_counts: dict[str, int] = {}
    lines: list[str] = []
    total_cells = 0

    for sheet_name, target_path in sheet_defs:
        ws_xml = members.get(target_path)
        if ws_xml is None:
            continue
        sheets_out.append(sheet_name)
        ws_root = _safe_parse_xml(ws_xml, member=target_path)
        rows_data: list[tuple[int, list[str]]] = []
        fallback_row_no = 0
        for el in ws_root.iter():
            if _local_tag(el.tag) != "row":
                continue
            fallback_row_no += 1
            if fallback_row_no > MAX_XLSX_ROWS:
                raise SourceEvidenceError(f"XLSX 工作表行数超过安全上限（{MAX_XLSX_ROWS} 行）")
            r_attr = el.attrib.get("r", "")
            row_no = int(r_attr) if r_attr.isdigit() else fallback_row_no
            row_map: dict[int, str] = {}
            next_col = 0
            for cell in el:
                if _local_tag(cell.tag) != "c":
                    continue
                total_cells += 1
                if total_cells > MAX_XLSX_CELLS:
                    raise SourceEvidenceError(f"XLSX 单元格总数超过安全上限（{MAX_XLSX_CELLS}）")
                ref = cell.attrib.get("r", "").strip()
                col_idx = _col_letters_to_index(ref) if ref else next_col
                if col_idx >= MAX_XLSX_COLS:
                    raise SourceEvidenceError(f"XLSX 工作表列数超过安全上限（{MAX_XLSX_COLS} 列）")
                next_col = col_idx + 1
                ctype = cell.attrib.get("t", "")
                val = ""
                if ctype == "inlineStr":
                    val = "".join(t.text for t in cell.iter() if _local_tag(t.tag) == "t" and t.text)
                else:
                    v_el = next((c for c in cell if _local_tag(c.tag) == "v"), None)
                    raw_v = (v_el.text or "") if v_el is not None else ""
                    if ctype == "s" and raw_v.isdigit():
                        s_i = int(raw_v)
                        val = shared_strings[s_i] if 0 <= s_i < len(shared_strings) else raw_v
                    elif ctype == "b":
                        val = "TRUE" if raw_v == "1" else "FALSE"
                    else:
                        val = raw_v
                cleaned_val = val.strip().replace("|", "\\|").replace("\n", " ")
                budget.charge(len(cleaned_val.encode("utf-8")) + 3)
                row_map[col_idx] = cleaned_val
            if row_map:
                max_c = max(row_map)
                empty_span = max(0, (max_c + 1) - len(row_map))
                budget.charge(empty_span * 3)
                row_vals = [row_map.get(c, "") for c in range(max_c + 1)]
                if any(row_vals):
                    rows_data.append((row_no, row_vals))

        row_counts[sheet_name] = len(rows_data)
        lines.append(f"# {sheet_name}")
        if rows_data:
            if len(rows_data) > 50:
                block_size = 50
                for start_i in range(0, len(rows_data), block_size):
                    sub = rows_data[start_i : start_i + block_size]
                    lines.append(f"## {sheet_name}!R{sub[0][0]}-R{sub[-1][0]}")
                    for rno, cells in sub:
                        lines.append(f"R{rno}: " + " | ".join(cells))
                    lines.append("")
            else:
                for rno, cells in rows_data:
                    lines.append(f"R{rno}: " + " | ".join(cells))
                lines.append("")
        else:
            lines.append("")

    text = "\n".join(lines).strip()
    if scan_secrets:
        _assert_clean_text(text)
    return {
        "format": "xlsx",
        "text": text,
        "metadata": {
            "sheets": sheets_out,
            "row_counts": row_counts,
        },
    }


def extract_pptx_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "deck.pptx",
    scan_secrets: bool = True,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Extract normalized Markdown text and `#Slide-<n>` anchors from a `.pptx` archive."""
    _check_evidence_deadline(deadline_mono, "PPTX 提取")
    budget = _TextBudget(deadline_mono=deadline_mono)
    if scan_secrets:
        _check_source_name(filename)
    members = _safe_read_ooxml_members(raw_bytes, filename=filename, scan_secrets=scan_secrets, deadline_mono=deadline_mono)
    slide_entries: list[tuple[int, str]] = []
    for name in members:
        m = _SLIDE_XML_RE.match(name)
        if m:
            slide_entries.append((int(m.group(1)), name))
    slide_entries.sort(key=lambda pair: pair[0])
    if not slide_entries:
        raise SourceEvidenceError(f"未找到 ppt/slides/slide*.xml，不是有效的 .pptx 文档：{filename!r}")

    headings_out: list[str] = []
    lines: list[str] = []
    for slide_num, member_name in slide_entries:
        root = _safe_parse_xml(members[member_name], member=member_name)
        title_text = ""
        body_lines: list[str] = []
        for sp in root.iter():
            if _local_tag(sp.tag) != "sp":
                continue
            is_title = False
            for ph in sp.iter():
                if _local_tag(ph.tag) == "ph":
                    ptype = str(ph.attrib.get("type") or "").lower()
                    if ptype in {"title", "ctrtitle"}:
                        is_title = True
                        break
            sp_paras: list[str] = []
            for p in sp.iter():
                if _local_tag(p.tag) != "p":
                    continue
                p_txt = "".join(t.text for t in p.iter() if _local_tag(t.tag) == "t" and t.text).strip()
                if p_txt:
                    budget.charge(len(p_txt.encode("utf-8")) + 4)
                    sp_paras.append(p_txt)
            if not sp_paras:
                continue
            if is_title and not title_text:
                title_text = " ".join(sp_paras)[:120]
            else:
                body_lines.extend(sp_paras)

        if not title_text and not body_lines:
            for p in root.iter():
                if _local_tag(p.tag) == "p":
                    p_txt = "".join(t.text for t in p.iter() if _local_tag(t.tag) == "t" and t.text).strip()
                    if p_txt:
                        budget.charge(len(p_txt.encode("utf-8")) + 4)
                        body_lines.append(p_txt)

        heading_label = f"Slide-{slide_num}: {title_text}" if title_text else f"Slide-{slide_num}"
        headings_out.append(heading_label)
        lines.append(f"# {heading_label}")
        for bl in body_lines:
            lines.append(f"- {bl}")

        notes_member = f"ppt/notesSlides/notesSlide{slide_num}.xml"
        if notes_member in members:
            notes_root = _safe_parse_xml(members[notes_member], member=notes_member)
            note_lines: list[str] = []
            for p in notes_root.iter():
                if _local_tag(p.tag) == "p":
                    nt = "".join(t.text for t in p.iter() if _local_tag(t.tag) == "t" and t.text).strip()
                    if nt and nt != str(slide_num):
                        budget.charge(len(nt.encode("utf-8")) + 2)
                        note_lines.append(nt)
            if note_lines:
                lines.append(f"Notes: {' '.join(note_lines)}")
        lines.append("")

    text = "\n".join(lines).strip()
    if scan_secrets:
        _assert_clean_text(text)
    return {
        "format": "pptx",
        "text": text,
        "metadata": {
            "slides_count": len(slide_entries),
            "headings": headings_out,
        },
    }


def extract_eml_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "message.eml",
    scan_secrets: bool = True,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Extract normalized Markdown text (`# Header`, `# Body`, `# Part-n`) from an `.eml` email."""
    _check_evidence_deadline(deadline_mono, "EML 提取")
    if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
        raise SourceEvidenceError(f"EML 文件超过大小上限：{filename!r}")
    if scan_secrets:
        _check_source_name(filename)
    budget = _TextBudget(deadline_mono=deadline_mono)
    try:
        msg = BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    except (MessageError, ValueError) as err:
        raise SourceEvidenceError(f"EML 解析失败：{filename!r}") from err
    if scan_secrets:
        _scan_eml_message_clean(msg, raw_bytes, deadline_mono=deadline_mono)
    subject = str(msg.get("subject") or "").strip()
    sender = str(msg.get("from") or "").strip()
    recipient = str(msg.get("to") or "").strip()
    date_hdr = str(msg.get("date") or "").strip()

    plain_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            if disp == "attachment":
                continue
            ctype = str(part.get_content_type() or "").lower()
            try:
                content = part.get_content()
            except Exception:  # noqa: BLE001
                payload = part.get_payload(decode=True)
                content = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else str(payload or "")
            if not isinstance(content, str):
                content = str(content or "")
            if ctype == "text/plain" and content.strip():
                body_s = content.strip()
                budget.charge(len(body_s.encode("utf-8")))
                plain_parts.append(body_s)
            elif ctype == "text/html" and content.strip():
                cleaned = _strip_html_for_eml(content)
                if cleaned:
                    budget.charge(len(cleaned.encode("utf-8")))
                    html_parts.append(cleaned)
    else:
        ctype = str(msg.get_content_type() or "text/plain").lower()
        try:
            content = msg.get_content()
        except Exception:  # noqa: BLE001
            payload = msg.get_payload(decode=True)
            content = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else str(payload or "")
        if not isinstance(content, str):
            content = str(content or "")
        if ctype == "text/html":
            cleaned = _strip_html_for_eml(content)
            if cleaned:
                budget.charge(len(cleaned.encode("utf-8")))
                html_parts.append(cleaned)
        elif content.strip():
            body_s = content.strip()
            budget.charge(len(body_s.encode("utf-8")))
            plain_parts.append(body_s)

    body_parts = plain_parts if plain_parts else html_parts
    lines = [
        "# Header",
        f"- Subject: {subject}",
        f"- From: {sender}",
        f"- To: {recipient}",
        f"- Date: {date_hdr}",
        "",
        "# Body",
    ]
    if len(body_parts) == 1:
        lines.append(body_parts[0])
    elif len(body_parts) > 1:
        for idx, part_txt in enumerate(body_parts, start=1):
            lines.append(f"## Part-{idx}")
            lines.append(part_txt)
            lines.append("")
    text = "\n".join(lines).strip()
    if scan_secrets:
        _assert_clean_text(text)
    return {
        "format": "eml",
        "text": text,
        "metadata": {
            "subject": subject,
            "from": sender,
            "to": recipient,
            "date": date_hdr,
        },
    }


def extract_srt_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "subtitles.srt",
    scan_secrets: bool = True,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Extract normalized Markdown text with `#HH:MM:SS` anchors from an `.srt` subtitle file."""
    _check_evidence_deadline(deadline_mono, "SRT 提取")
    if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
        raise SourceEvidenceError(f"SRT 文件超过大小上限：{filename!r}")
    if b"\x00" in raw_bytes:
        raise SourceEvidenceError(f"SRT 文件包含非法二进制字节：{filename!r}")
    if scan_secrets:
        _check_source_name(filename)
    raw_text = raw_bytes.decode("utf-8-sig", errors="replace")
    if scan_secrets:
        _assert_clean_text(raw_text)
        if "<" in raw_text:
            _assert_clean_text(re.sub(r"<[^>]+>", "", raw_text))
    raw_lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    cues: list[tuple[str, float, str]] = []  # (hhmmss, end_sec, text)
    i = 0
    n = len(raw_lines)
    while i < n:
        if (i & 255) == 0:
            _check_evidence_deadline(deadline_mono, "SRT 字幕解析")
        ln = raw_lines[i].strip()
        if not ln:
            i += 1
            continue
        if ln.isdigit() and i + 1 < n and _SRT_TIME_RE.match(raw_lines[i + 1]):
            i += 1
            ln = raw_lines[i].strip()
        tm = _SRT_TIME_RE.match(ln)
        if tm:
            sh, sm, ss = int(tm.group(1)), int(tm.group(2)), int(tm.group(3))
            eh, em, es, ems = int(tm.group(5)), int(tm.group(6)), int(tm.group(7)), int(tm.group(8))
            hhmmss = f"{sh:02d}:{sm:02d}:{ss:02d}"
            end_sec = eh * 3600 + em * 60 + es + (ems / 1000.0)
            i += 1
            cue_lines: list[str] = []
            while i < n and raw_lines[i].strip():
                cue_lines.append(re.sub(r"<[^>]+>", "", raw_lines[i].strip()))
                i += 1
            cue_body = " ".join(c for c in cue_lines if c).strip()
            if cue_body:
                cues.append((hhmmss, end_sec, cue_body))
        else:
            i += 1

    duration_sec = round(max((c[1] for c in cues), default=0.0), 3)
    out_lines: list[str] = []
    if len(cues) <= 200:
        for hhmmss, _end, body in cues:
            out_lines.append(f"## {hhmmss}")
            out_lines.append(body)
            out_lines.append("")
    else:
        # Group into 60-second windows while preserving individual timestamps inline.
        last_bucket = -1
        for hhmmss, _end, body in cues:
            h, m, s = (int(x) for x in hhmmss.split(":"))
            bucket = (h * 3600 + m * 60 + s) // 60
            if bucket != last_bucket:
                last_bucket = bucket
                bh, rem = divmod(bucket * 60, 3600)
                bm, bs = divmod(rem, 60)
                out_lines.append(f"## {bh:02d}:{bm:02d}:{bs:02d}")
            out_lines.append(f"[{hhmmss}] {body}")
        out_lines.append("")

    text = "\n".join(out_lines).strip()
    if scan_secrets:
        _assert_clean_text(text)
    return {
        "format": "srt",
        "text": text,
        "metadata": {
            "cue_count": len(cues),
            "duration_sec": duration_sec,
        },
    }


def extract_source_document(
    source: Path | bytes,
    *,
    filename: str = "",
    scan_secrets: bool = True,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Extract canonical UTF-8 text, format metadata, and hashes for any supported source format."""
    _check_evidence_deadline(deadline_mono, "素材提取")
    if isinstance(source, Path):
        fname = filename or source.name
        suffix = Path(fname).suffix.lower()
        size = source.stat().st_size
        if suffix in _OOXML_SUFFIXES:
            if size > MAX_OOXML_ARCHIVE_BYTES:
                raise SourceEvidenceError(
                    f"OOXML 原始压缩包超过上限（{MAX_OOXML_ARCHIVE_BYTES // (1024 * 1024)} MB）：{fname!r}"
                )
        elif size > MAX_TEXT_EXTRACT_BYTES:
            raise SourceEvidenceError(f"文件超过最大提取上限（{MAX_TEXT_EXTRACT_BYTES // (1024 * 1024)} MB）：{fname!r}")
        raw_bytes = source.read_bytes()
    else:
        fname = filename or "source.txt"
        suffix = Path(fname).suffix.lower()
        raw_bytes = bytes(source)

    if scan_secrets:
        assert_source_bytes_clean(fname, raw_bytes, deadline_mono=deadline_mono)

    if suffix == ".docx":
        extracted = extract_docx_bytes(raw_bytes, filename=fname, scan_secrets=False, deadline_mono=deadline_mono)
    elif suffix == ".xlsx":
        extracted = extract_xlsx_bytes(raw_bytes, filename=fname, scan_secrets=False, deadline_mono=deadline_mono)
    elif suffix == ".pptx":
        extracted = extract_pptx_bytes(raw_bytes, filename=fname, scan_secrets=False, deadline_mono=deadline_mono)
    elif suffix == ".eml":
        extracted = extract_eml_bytes(raw_bytes, filename=fname, scan_secrets=False, deadline_mono=deadline_mono)
    elif suffix == ".srt":
        extracted = extract_srt_bytes(raw_bytes, filename=fname, scan_secrets=False, deadline_mono=deadline_mono)
    else:
        if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
            raise SourceEvidenceError(f"文本文件超过提取上限（{MAX_TEXT_EXTRACT_BYTES // (1024 * 1024)} MB）：{fname!r}")
        if b"\x00" in raw_bytes:
            raise SourceEvidenceError(f"检测到二进制内容，暂不支持直接作为文本读取：{fname!r}")
        extracted = {
            "format": suffix.lstrip(".") or "txt",
            "text": raw_bytes.decode("utf-8", errors="replace"),
            "metadata": {},
        }

    _check_evidence_deadline(deadline_mono, "素材后处理")
    text = str(extracted["text"])
    if scan_secrets:
        findings = scan_text(text)
        if findings:
            kinds = ", ".join(f.kind for f in findings)
            raise SecretInPayload(f"素材 {fname} 疑似包含明文凭据（{kinds}），已拒绝入库；请脱敏后再上传。")

    full_sha = sha256_text(text)
    parsed = parse_markdown_document(text)
    return {
        "format": extracted["format"],
        "text": text,
        "sha256": full_sha,
        "short_hash": short_hash(full_sha),
        "metadata": extracted["metadata"],
        "parsed": parsed,
    }


def chunk_document_to_blobs(
    rel_path: str,
    text: str,
    blob_store: Any,
    *,
    max_chunk_bytes: int = CHUNK_MAX_BYTES,
) -> dict[str, Any]:
    """Deterministically chunk a large document (<= 64 KB/chunk) into content-addressed BlobStore."""
    from daedalus.security.outbound import assert_outbound_clean

    assert_outbound_clean(str(rel_path or ""), where="chunk_document_path")
    assert_outbound_clean(text, where=f"chunk_document:{rel_path}")
    cap = max(1024, min(int(max_chunk_bytes), CHUNK_MAX_BYTES))
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    full_sha = sha256_text(text)
    total_bytes = len(text.encode("utf-8"))

    raw_chunks: list[tuple[str, int, int, str]] = []  # (anchor, line_start, line_end, chunk_text)
    cur_lines: list[str] = []
    cur_bytes = 0
    cur_start = 1
    cur_anchor = ""

    def _flush(end_line: int) -> None:
        nonlocal cur_lines, cur_bytes
        if not cur_lines:
            return
        chunk_body = "\n".join(cur_lines)
        raw_chunks.append((cur_anchor, cur_start, end_line, chunk_body))
        cur_lines = []
        cur_bytes = 0

    for idx, line in enumerate(lines):
        line_no = idx + 1
        h_match = _HEADING_RE.match(line)
        if h_match and cur_lines:
            _flush(line_no - 1)
            cur_start = line_no
            cur_anchor = h_match.group(2).strip()[:160]
        elif h_match and not cur_lines:
            cur_start = line_no
            cur_anchor = h_match.group(2).strip()[:160]

        line_bytes = len((line + "\n").encode("utf-8"))
        if line_bytes > cap:
            if cur_lines:
                _flush(line_no - 1)
            # Split single oversized line safely on UTF-8 boundaries.
            encoded_line = line.encode("utf-8")
            offset = 0
            while offset < len(encoded_line):
                piece = encoded_line[offset : offset + cap]
                while len(piece) > 0:
                    try:
                        piece_str = piece.decode("utf-8")
                        break
                    except UnicodeDecodeError:
                        piece = piece[:-1]
                else:
                    piece_str = encoded_line[offset : offset + cap].decode("utf-8", errors="ignore")
                raw_chunks.append((cur_anchor, line_no, line_no, piece_str))
                offset += max(len(piece), 1)
            cur_start = line_no + 1
            continue

        if cur_lines and (cur_bytes + line_bytes) > cap:
            _flush(line_no - 1)
            cur_start = line_no
        if not cur_lines:
            cur_start = line_no
        cur_lines.append(line)
        cur_bytes += line_bytes

    if cur_lines:
        _flush(len(lines))

    def _write_chunks(target_store: Any) -> dict[str, Any]:
        manifest_chunks: list[dict[str, Any]] = []
        for c_idx, (anchor, l_start, l_end, c_text) in enumerate(raw_chunks):
            c_bytes = c_text.encode("utf-8")
            ref = target_store.put_bytes(c_bytes, media_type="text/plain; charset=utf-8")
            manifest_chunks.append(
                {
                    "chunk_index": c_idx,
                    "anchor": anchor,
                    "line_start": l_start,
                    "line_end": l_end,
                    "byte_len": len(c_bytes),
                    "blob_sha256": ref.sha256,
                    "short_hash": short_hash(ref.sha256),
                }
            )

        manifest_payload = {
            "rel_path": rel_path,
            "total_bytes": total_bytes,
            "content_sha256": full_sha,
            "short_hash": short_hash(full_sha),
            "chunk_count": len(manifest_chunks),
            "chunks": manifest_chunks,
        }
        manifest_ref = target_store.put_json(manifest_payload)
        manifest_payload["manifest_blob_sha256"] = manifest_ref.sha256
        return manifest_payload

    batch_fn = getattr(blob_store, "batch", None)
    if callable(batch_fn):
        staged_store = batch_fn()
        manifest = _write_chunks(staged_store)
        staged_store.commit()
        return manifest
    return _write_chunks(blob_store)


def find_obsidian_vault(workspace_root: Path) -> tuple[Path, str] | None:
    """Detect if `workspace_root` sits inside (or is) an Obsidian vault containing `.obsidian/`."""
    cur = workspace_root.resolve()
    for _ in range(6):
        if (cur / ".obsidian").is_dir():
            return cur, cur.name
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def build_obsidian_uri(
    workspace_root: Path,
    rel_path: str,
    *,
    heading: str = "",
) -> str:
    """Build an official `obsidian://open?vault=...&file=...` deep link when inside a vault."""
    vault = find_obsidian_vault(workspace_root)
    if vault is None:
        return ""
    vault_root, vault_name = vault
    try:
        full_path = (workspace_root.resolve() / rel_path).resolve()
        vault_rel = full_path.relative_to(vault_root).as_posix()
    except (OSError, ValueError):
        return ""
    target = f"{vault_rel}#{heading.strip()}" if heading.strip() else vault_rel
    return f"obsidian://open?vault={quote(vault_name, safe='')}&file={quote(target, safe='')}"


_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})(.*)$")


def _parse_fence_open(stripped: str) -> tuple[str, int] | None:
    """Return `(fence_char, fence_len)` for GFM opening fences; ignore inline code like ````a````."""
    m = _FENCE_OPEN_RE.match(stripped)
    if not m:
        return None
    marker, rest = m.group(1), m.group(2)
    if marker[0] == "`" and "`" in rest:
        return None
    return marker[0], len(marker)


def _is_fence_close(stripped: str, fence_char: str, fence_len: int) -> bool:
    return len(stripped) >= fence_len and set(stripped) == {fence_char}


def parse_markdown_document(text: str) -> dict[str, Any]:
    """Deterministically parse frontmatter, headings with line spans, tags, and open tasks."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    frontmatter: dict[str, str] = {}
    start_idx = 0

    if lines and lines[0].strip() == "---":
        for idx in range(1, min(len(lines), 60)):
            if lines[idx].strip() == "---":
                for fm_line in lines[1:idx]:
                    if ":" in fm_line:
                        k, v = fm_line.split(":", 1)
                        key = k.strip()
                        val = v.strip().strip('"').strip("'")
                        if key and len(frontmatter) < 20:
                            frontmatter[key] = val[:200]
                start_idx = idx + 1
                break

    headings: list[dict[str, Any]] = []
    tags: list[str] = []
    seen_tags: set[str] = set()
    open_tasks: list[dict[str, Any]] = []
    fence_state: tuple[str, int] | None = None
    current_heading = ""

    for zero_idx in range(start_idx, len(lines)):
        line_no = zero_idx + 1
        line = lines[zero_idx]
        stripped = line.strip()
        if fence_state is not None:
            if _is_fence_close(stripped, fence_state[0], fence_state[1]):
                fence_state = None
            continue
        opened = _parse_fence_open(stripped)
        if opened is not None:
            fence_state = opened
            continue

        h_match = _HEADING_RE.match(line)
        if h_match:
            lvl = len(h_match.group(1))
            title = h_match.group(2).strip()
            current_heading = title
            headings.append(
                {
                    "level": lvl,
                    "text": title[:160],
                    "line_start": line_no,
                    "line_end": len(lines),
                }
            )
            continue

        for t_match in _TAG_RE.finditer(line):
            tag = t_match.group(1)
            if tag not in seen_tags and len(tags) < 30:
                seen_tags.add(tag)
                tags.append(tag)

        task_match = _TASK_RE.match(line)
        if task_match and task_match.group(1) == " ":
            open_tasks.append(
                {
                    "line": line_no,
                    "heading": current_heading,
                    "text": task_match.group(2).strip()[:240],
                }
            )

    # Compute exact section line_end for every heading.
    for i, item in enumerate(headings):
        lvl = item["level"]
        end = len(lines)
        for j in range(i + 1, len(headings)):
            if headings[j]["level"] <= lvl:
                end = headings[j]["line_start"] - 1
                break
        item["line_end"] = max(item["line_start"], end)

    return {
        "frontmatter": frontmatter,
        "headings": headings,
        "tags": tags,
        "open_tasks": open_tasks,
        "line_count": len(lines),
    }


def index_workspace_sources(
    workspace_root: Path,
    *,
    include_drafts: bool = False,
    max_files: int = 120,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """List and index authorized read-only source documents with hashes, headings & Obsidian info."""
    _check_evidence_deadline(deadline_mono, "工作区素材索引")
    root = workspace_root.resolve()
    vault_info = find_obsidian_vault(root)
    if not root.is_dir():
        return {
            "workspace_root": str(root),
            "obsidian_vault": vault_info[1] if vault_info else "",
            "sources": [],
            "truncated": False,
        }

    cap = max(1, min(int(max_files), 400))
    # Phase 1: Collect lightweight metadata only (enforcing ALWAYS_DENIED_PATHS & single-link checks)
    # before reading content, so large Obsidian vaults never read/hash thousands of files just to display `cap` items.
    raw_candidates: list[tuple[int, float, str, Path, int, bool, bool, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        _check_evidence_deadline(deadline_mono, "工作区素材扫描")
        dirnames[:] = sorted(d for d in dirnames if d.casefold() not in _IGNORED_DIRS and not d.startswith("."))
        cur = Path(dirpath)
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            candidate = cur / fname
            try:
                st = os.lstat(candidate)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    continue
                resolved = candidate.resolve()
                if not resolved.is_relative_to(root):
                    continue
                rel = normalize_path(candidate.relative_to(root).as_posix())
                if not rel or matches_any(ALWAYS_DENIED_PATHS, rel, case_sensitive=False):
                    continue
                suffix = resolved.suffix.lower()
                if suffix not in _SOURCE_SUFFIXES:
                    continue
                rel_cf = rel.casefold()
                is_draft = rel_cf.startswith("drafts/") or rel_cf.startswith("reports/")
                if is_draft and not include_drafts:
                    continue
                max_sz = MAX_OOXML_ARCHIVE_BYTES if suffix in _OOXML_SUFFIXES else MAX_TEXT_EXTRACT_BYTES
                if st.st_size > max_sz:
                    continue
            except OSError:
                continue
            in_sources_dir = rel_cf.startswith("sources/")
            priority = 0 if in_sources_dir else 1
            raw_candidates.append((priority, -st.st_mtime, rel, resolved, int(st.st_size), is_draft, in_sources_dir, fname))

    raw_candidates.sort(key=lambda row: (row[0], row[1], row[2]))
    truncated = len(raw_candidates) > cap
    entries: list[dict[str, Any]] = []
    for _prio, neg_mtime, rel, resolved, size_bytes, is_draft, in_sources_dir, fname in raw_candidates[:cap]:
        _check_evidence_deadline(deadline_mono, "工作区素材列表提取")
        try:
            suffix = resolved.suffix.lower()
            max_sz = MAX_OOXML_ARCHIVE_BYTES if suffix in _OOXML_SUFFIXES else MAX_TEXT_EXTRACT_BYTES
            # Bind listing to the exact same step-by-step `O_NOFOLLOW` single-link bounded reader (`B-02`).
            raw, live_st = safe_read_bounded_file(
                root,
                rel,
                max_bytes=max_sz,
                check_policy=True,
                deadline_mono=deadline_mono,
            )
            size_bytes = int(live_st.st_size)
            if suffix in _RICH_SOURCE_SUFFIXES:
                doc = extract_source_document(raw, filename=fname, scan_secrets=True, deadline_mono=deadline_mono)
                text = doc["text"]
                full_sha = doc["sha256"]
                parsed = doc["parsed"]
                doc_format = doc["format"]
                doc_meta = doc["metadata"]
            else:
                if b"\x00" in raw:
                    continue
                text = raw.decode("utf-8", errors="replace")
                _assert_clean_text(text)
                full_sha = sha256_text(text)
                parsed = parse_markdown_document(text)
                doc_format = suffix.lstrip(".") or "txt"
                doc_meta = {}
        except (OSError, BoundaryViolation, SourceEvidenceError, SecretInPayload):
            continue
        entries.append(
            {
                "path": rel,
                "name": fname,
                "format": doc_format,
                "metadata": doc_meta,
                "role": "draft" if is_draft else ("uploaded_source" if in_sources_dir else "workspace_note"),
                "readonly_protected": in_sources_dir,
                "size_bytes": size_bytes,
                "sha256": full_sha,
                "short_hash": short_hash(full_sha),
                "modified_at": datetime.fromtimestamp(-neg_mtime, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "headings": parsed["headings"][:20],
                "tags": parsed["tags"][:15],
                "open_tasks_count": len(parsed["open_tasks"]),
                "obsidian_uri": build_obsidian_uri(root, rel),
            }
        )

    return {
        "workspace_root": str(root),
        "obsidian_vault": vault_info[1] if vault_info else "",
        "sources": entries,
        "truncated": truncated,
    }


def _slice_heading_snippet(
    text: str,
    *,
    heading: str = "",
    max_chars: int = 6000,
) -> tuple[str, bool, bool, int, int, str, bool]:
    """Slice snippet lines by heading; returns `(matched_heading, exact, found, start, end, snippet, truncated)`."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    parsed = parse_markdown_document(text)
    matched_heading = ""
    heading_exact = False
    line_start = 1
    line_end = min(len(lines), 80)

    target_heading = heading.strip().lstrip("#").strip()
    if target_heading:
        lower_target = target_heading.lower()
        found = next(
            (h for h in parsed["headings"] if h["text"].strip().lower() == lower_target),
            None,
        )
        if found is not None:
            heading_exact = True
        else:
            found = next(
                (h for h in parsed["headings"] if lower_target in h["text"].strip().lower()),
                None,
            )
        if found is not None:
            matched_heading = found["text"]
            line_start = int(found["line_start"])
            line_end = int(found["line_end"])
        else:
            # Structured C05 anchors:
            # 1) `#<SheetName>!R<start>-R<end>` for `.xlsx`
            xlsx_m = _XLSX_RANGE_ANCHOR_RE.match(target_heading)
            if xlsx_m:
                sheet_name = xlsx_m.group(1).strip().lower()
                r_start = int(xlsx_m.group(2))
                r_end = int(xlsx_m.group(3) or r_start)
                sheet_h = next(
                    (h for h in parsed["headings"] if h["text"].strip().lower() == sheet_name),
                    None,
                )
                if sheet_h is not None:
                    s_start = int(sheet_h["line_start"])
                    s_end = int(sheet_h["line_end"])
                    matched_lines: list[int] = []
                    for li in range(s_start, s_end + 1):
                        ln = lines[li - 1]
                        rm = re.match(r"^R(\d+):", ln)
                        if rm and r_start <= int(rm.group(1)) <= r_end:
                            matched_lines.append(li)
                    if matched_lines:
                        matched_heading = target_heading
                        heading_exact = True
                        line_start = matched_lines[0]
                        line_end = matched_lines[-1]
            # 2) `#P<n>` paragraph anchor for `.docx` / text documents
            if not matched_heading:
                p_m = _P_ANCHOR_RE.match(target_heading)
                if p_m:
                    p_idx = int(p_m.group(1))
                    para_spans: list[tuple[int, int]] = []
                    idx_i = 0
                    while idx_i < len(lines):
                        if lines[idx_i].strip() and not _HEADING_RE.match(lines[idx_i]):
                            st_l = idx_i + 1
                            while idx_i + 1 < len(lines) and lines[idx_i + 1].strip():
                                idx_i += 1
                            para_spans.append((st_l, idx_i + 1))
                        idx_i += 1
                    if 1 <= p_idx <= len(para_spans):
                        matched_heading = f"P{p_idx}"
                        heading_exact = True
                        line_start, line_end = para_spans[p_idx - 1]
            # 3) `#HH:MM:SS` timestamp anchor for `.srt`
            if not matched_heading:
                srt_m = _SRT_ANCHOR_RE.match(target_heading)
                if srt_m:
                    ts_tok = srt_m.group(1)
                    if len(ts_tok.split(":")[0]) == 1:
                        ts_tok = "0" + ts_tok
                    for li, ln in enumerate(lines, start=1):
                        if ts_tok in ln:
                            matched_heading = ts_tok
                            heading_exact = True
                            line_start = li
                            line_end = min(len(lines), li + 4)
                            break

    snippet_raw = "\n".join(lines[line_start - 1 : line_end])
    truncated = len(snippet_raw) > max_chars
    if truncated:
        snippet_raw = snippet_raw[:max_chars] + "\n...[已截断]"
    heading_found = bool(matched_heading) if target_heading else True
    return (
        matched_heading,
        heading_exact if target_heading else True,
        heading_found,
        line_start,
        line_end,
        redact_text(snippet_raw),
        truncated,
    )


def safe_read_bounded_file(
    root: Path,
    rel_path: str,
    *,
    max_bytes: int | None = None,
    check_policy: bool = True,
    deadline_mono: float | None = None,
) -> tuple[bytes, os.stat_result]:
    """Open one regular, unlinked file beneath `root` via step-by-step `O_NOFOLLOW` `dir_fd` walk."""
    from daedalus.errors import ModelTimeout

    if deadline_mono is not None and time.monotonic() >= deadline_mono:
        raise ModelTimeout(f"文件读取已达到墙钟期限：{rel_path!r}")
    resolved_root = Path(root).resolve()
    clean = str(rel_path or "").strip().replace("\\", "/")
    if not clean or "\x00" in clean or clean.startswith("/") or clean.startswith("~") or _WIN_DRIVE_RE.match(clean):
        raise BoundaryViolation(f"invalid relative path: {rel_path!r}")
    parts = clean.split("/")
    if not parts or any(not p or p in {".", ".."} or p.strip() != p for p in parts):
        raise BoundaryViolation(f"path traversal refused: {rel_path!r}")
    if check_policy:
        if any(p.startswith(".") or p.casefold() in _IGNORED_DIRS for p in parts):
            raise BoundaryViolation(f"hidden or ignored path segment refused: {rel_path!r}")
        norm_rel = normalize_path(clean)
        if (
            not norm_rel
            or matches_any(ALWAYS_DENIED_PATHS, norm_rel)
            or matches_any(ALWAYS_DENIED_PATHS, norm_rel.casefold())
            or Path(norm_rel).suffix.lower() in _DISALLOWED_SOURCE_SUFFIXES
        ):
            raise BoundaryViolation(f"path denied by platform policy: {norm_rel or rel_path}")

    suffix = Path(parts[-1]).suffix.lower()
    if max_bytes is not None:
        limit = int(max_bytes)
    elif suffix in _OOXML_SUFFIXES:
        limit = MAX_OOXML_ARCHIVE_BYTES
    else:
        limit = MAX_TEXT_EXTRACT_BYTES

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    dir_flag = getattr(os, "O_DIRECTORY", 0)
    base_flags = os.O_RDONLY | nofollow
    try:
        parent = os.open(resolved_root, base_flags | dir_flag)
        try:
            for part in parts[:-1]:
                if deadline_mono is not None and time.monotonic() >= deadline_mono:
                    raise ModelTimeout(f"路径遍历已达到墙钟期限：{rel_path!r}")
                child = os.open(part, base_flags | dir_flag, dir_fd=parent)
                os.close(parent)
                parent = child
            fd = os.open(parts[-1], base_flags | nonblock, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise BoundaryViolation(f"refusing non-regular or hardlinked file: {rel_path!r}")
            if info.st_size > limit:
                raise SourceEvidenceError(f"file exceeds safe read limit ({limit} bytes): {rel_path!r}")
            if deadline_mono is None:
                raw = stream.read(info.st_size + 1)
            else:
                buf = bytearray()
                target_read = info.st_size + 1
                while len(buf) < target_read:
                    if time.monotonic() >= deadline_mono:
                        raise ModelTimeout(f"分块读取文件已达到墙钟期限：{rel_path!r}")
                    chunk = stream.read(min(65536, target_read - len(buf)))
                    if not chunk:
                        break
                    buf.extend(chunk)
                raw = bytes(buf)
            if len(raw) != info.st_size:
                raise SourceEvidenceError(f"file changed during read: {rel_path!r}")
            return raw, info
    except (FileNotFoundError, BoundaryViolation, SourceEvidenceError, ModelTimeout):
        raise
    except OSError as err:
        raise BoundaryViolation(f"unable to open file safely (symlink/escape refused): {rel_path!r}") from err


def extract_source_snippet(
    workspace_root: Path,
    rel_path: str,
    *,
    heading: str = "",
    expected_hash: str = "",
    max_chars: int = 6000,
    historical_text: str = "",
    blob_store: Any = None,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Resolve a cited source path + optional heading using the exact platform read boundary."""
    from daedalus.security.outbound import assert_outbound_clean

    _check_evidence_deadline(deadline_mono, "素材片段提取")
    root = workspace_root.resolve()
    clean = str(rel_path or "").strip().replace("\\", "/")
    if not clean or "\x00" in clean or clean.startswith("/") or clean.startswith("~"):
        raise BoundaryViolation(f"invalid source path: {rel_path!r}")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise BoundaryViolation(f"source path traversal refused: {rel_path!r}")
    norm_input = normalize_path(clean)
    if (
        not norm_input
        or any(p.startswith(".") for p in parts)
        or matches_any(ALWAYS_DENIED_PATHS, norm_input, case_sensitive=False)
        or Path(norm_input).suffix.lower() in _DISALLOWED_SOURCE_SUFFIXES
    ):
        raise BoundaryViolation(f"source path denied by platform policy: {norm_input or clean}")

    norm_rel = norm_input
    direct_candidate = root.joinpath(*parts)
    if direct_candidate.is_symlink():
        raise BoundaryViolation(f"symlink source refused: {rel_path!r}")
    # Allow shorthand filename lookup inside sources/ when model cited `meeting.md` directly.
    if not direct_candidate.exists() and len(parts) == 1:
        alt = root / "sources" / parts[0]
        if alt.is_symlink():
            raise BoundaryViolation(f"symlink source refused: {rel_path!r}")
        if alt.exists():
            norm_rel = normalize_path(f"sources/{parts[0]}")

    suffix = Path(norm_rel).suffix.lower()
    max_preview_bytes = MAX_SOURCE_UPLOAD_BYTES * 2
    if suffix in _OOXML_SUFFIXES:
        read_limit = MAX_OOXML_ARCHIVE_BYTES
    elif suffix in _RICH_SOURCE_SUFFIXES or blob_store is not None:
        read_limit = MAX_TEXT_EXTRACT_BYTES
    else:
        read_limit = max_preview_bytes

    try:
        raw, file_stat = safe_read_bounded_file(
            root,
            norm_rel,
            max_bytes=read_limit,
            check_policy=True,
            deadline_mono=deadline_mono,
        )
    except FileNotFoundError:
        raise FileNotFoundError(f"source file not found: {clean!r}") from None
    except SourceEvidenceError as err:
        if "exceeds safe read limit" in str(err) and suffix not in _RICH_SOURCE_SUFFIXES and blob_store is None:
            raise SourceEvidenceError(f"source file exceeds preview limit ({max_preview_bytes // 1024} KB): {clean!r}") from None
        raise

    file_size = int(file_stat.st_size)

    # Fast path: use indexed chunk manifest ONLY when live `(mtime_ns, size_bytes)` matches
    # the secret-scanned indexed record AND cached chunks pass outbound secret verification.
    chunk_manifest: dict[str, Any] | None = None
    if blob_store is not None and file_size > CHUNK_THRESHOLD_BYTES:
        with suppress(Exception):
            idx_obj = SourceIndex(root, blob_store=blob_store)
            try:
                rec = idx_obj.get_file_record(norm_rel)
                if (
                    rec
                    and rec.get("chunk_manifest")
                    and int(rec.get("mtime_ns", -1)) == int(file_stat.st_mtime_ns)
                    and int(rec.get("size_bytes", -1)) == file_size
                ):
                    manifest_cand = rec["chunk_manifest"]
                    if suffix not in _RICH_SOURCE_SUFFIXES:
                        live_sha = sha256_text(raw.decode("utf-8", errors="replace"))
                        if live_sha == str(manifest_cand.get("content_sha256") or ""):
                            chunk_manifest = manifest_cand
                    else:
                        chunk_manifest = manifest_cand
            finally:
                idx_obj.close()

    if chunk_manifest and blob_store is not None:
        full_sha = str(chunk_manifest.get("content_sha256") or "")
        cur_short = short_hash(full_sha)
        target_h = heading.strip().lstrip("#").strip()
        chunks_list = chunk_manifest.get("chunks") or []
        chosen_chunks: list[dict[str, Any]] = []
        if target_h:
            low_t = target_h.lower()
            chosen_chunks = [c for c in chunks_list if str(c.get("anchor") or "").strip().lower() == low_t]
            if not chosen_chunks:
                chosen_chunks = [c for c in chunks_list if low_t in str(c.get("anchor") or "").strip().lower()]
        if not chosen_chunks and chunks_list:
            chosen_chunks = [chunks_list[0]]
        if chosen_chunks:
            chunk_texts: list[str] = []
            for c in chosen_chunks[:3]:
                with suppress(FileNotFoundError, ValueError, OSError):
                    chunk_texts.append(blob_store.get_text(str(c["blob_sha256"])))
            if chunk_texts:
                combined = "\n".join(chunk_texts)
                assert_outbound_clean(combined, where=f"source_snippet_cached:{norm_rel}")
                matched_h = str(chosen_chunks[0].get("anchor") or "")
                h_exact = bool(target_h and matched_h.lower() == target_h.lower()) if target_h else True
                h_found = bool(matched_h and (not target_h or target_h.lower() in matched_h.lower()))
                truncated = len(combined) > max_chars
                snippet_raw = (combined[:max_chars] + "\n...[已截断]") if truncated else combined
                clean_expected = expected_hash.strip().lstrip("@").lower()
                version_changed = bool(clean_expected and not full_sha.lower().startswith(clean_expected))
                return {
                    "path": norm_rel,
                    "heading": matched_h or target_h,
                    "heading_found": h_found,
                    "heading_exact": h_exact,
                    "line_start": int(chosen_chunks[0].get("line_start") or 1),
                    "line_end": int(chosen_chunks[-1].get("line_end") or 1),
                    "sha256": full_sha,
                    "short_hash": cur_short,
                    "expected_hash": clean_expected,
                    "version_changed": version_changed,
                    "historical_version_available": False,
                    "historical_snippet": "",
                    "truncated": truncated,
                    "chunked": True,
                    "chunk_count": int(chunk_manifest.get("chunk_count") or len(chunks_list)),
                    "snippet": redact_text(snippet_raw),
                    "obsidian_uri": build_obsidian_uri(root, norm_rel, heading=matched_h),
                }

    # Always run full format + secret verification on the single immutable bytes snapshot
    # BEFORE any chunk persistence to BlobStore or snippet return (SEC-06 / P1-REQ-18).
    doc = extract_source_document(raw, filename=Path(norm_rel).name, scan_secrets=True, deadline_mono=deadline_mono)
    text = doc["text"]
    full_sha = doc["sha256"]

    if blob_store is not None and len(text.encode("utf-8")) > CHUNK_THRESHOLD_BYTES:
        chunk_document_to_blobs(norm_rel, text, blob_store)

    cur_short = short_hash(full_sha)
    (
        matched_heading,
        heading_exact,
        heading_found,
        line_start,
        line_end,
        snippet_text,
        truncated,
    ) = _slice_heading_snippet(text, heading=heading, max_chars=max_chars)

    target_heading = heading.strip().lstrip("#").strip()
    clean_expected = expected_hash.strip().lstrip("@").lower()
    version_changed = bool(clean_expected and not full_sha.lower().startswith(clean_expected))

    historical_snippet = ""
    historical_available = False
    if version_changed and historical_text:
        hist_sha = sha256_text(historical_text)
        if not clean_expected or hist_sha.lower().startswith(clean_expected):
            _, _, _, _, _, historical_snippet, _ = _slice_heading_snippet(
                historical_text,
                heading=heading,
                max_chars=max_chars,
            )
            historical_available = True

    return {
        "path": norm_rel,
        "heading": matched_heading or target_heading,
        "heading_found": heading_found,
        "heading_exact": heading_exact,
        "line_start": line_start,
        "line_end": line_end,
        "sha256": full_sha,
        "short_hash": cur_short,
        "expected_hash": clean_expected,
        "version_changed": version_changed,
        "historical_version_available": historical_available,
        "historical_snippet": historical_snippet,
        "truncated": truncated,
        "snippet": snippet_text,
        "obsidian_uri": build_obsidian_uri(root, norm_rel, heading=matched_heading),
    }


def parse_citation_spec(raw_spec: str) -> dict[str, str]:
    """Parse `<path>[#<heading>][ @<hash>]` inside `[来源: ...]`."""
    spec = raw_spec.strip()
    short_h = ""
    hash_match = re.search(r"\s+@([A-Fa-f0-9]{6,64})\s*$", spec)
    if hash_match:
        short_h = hash_match.group(1).lower()
        spec = spec[: hash_match.start()].strip()
    heading = ""
    if "#" in spec:
        path_part, heading_part = spec.split("#", 1)
        path_part = path_part.strip()
        heading = heading_part.strip()
    else:
        path_part = spec
    return {"path": path_part, "heading": heading, "short_hash": short_h}


_TABLE_SEP_RE = re.compile(r"^\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?$")


def audit_draft_evidence(
    workspace_root: Path,
    draft_rel_path: str,
    draft_text: str,
    *,
    preindexed_sources: dict[str, tuple[str, list[str]]] | None = None,
    bundle_sources: dict[str, bytes] | None = None,
    deadline_mono: float | None = None,
) -> dict[str, Any]:
    """Deterministically inspect citation validity (version + heading), tables, prose & gaps.

    Honesty invariants:
    - Stale-hash citations and missing-heading citations NEVER count toward valid coverage.
    - Markdown table data rows and fact-section prose are audited in addition to bullets.
    - When `total_checked == 0`, returns `coverage_ratio=None` (`evaluated=False`) rather than 100%.
    - Separates machine-verifiable checks (`version_verified`, `heading_verified`) from
      human fact sign-off (`human_verified=False`).
    """
    from daedalus.errors import ModelTimeout

    def _check_deadline() -> None:
        if deadline_mono is not None and time.monotonic() >= deadline_mono:
            raise ModelTimeout("证据引用核验已达到墙钟期限")

    _check_deadline()
    lines = draft_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    citations: list[dict[str, Any]] = []
    broken_citations: list[dict[str, Any]] = []
    stale_citations: list[dict[str, Any]] = []
    missing_heading_citations: list[dict[str, Any]] = []
    uncited_claims: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    unresolved_items: list[dict[str, Any]] = []

    file_meta_cache: dict[str, tuple[str, list[str]] | None] = {}
    source_hashes: dict[str, str] = {}
    structured_text: dict[str, str] = {}
    anchor_matches: dict[tuple[str, str], bool] = {}

    def _resolve_file_meta(rel: str) -> tuple[str, list[str]] | None:
        _check_deadline()
        if rel in file_meta_cache:
            return file_meta_cache[rel]
        try:
            _authorize_evidence_path(rel)
            if rel.startswith(("drafts/", "reports/")) or Path(rel).suffix.lower() not in _SOURCE_SUFFIXES:
                raise BoundaryViolation("citation is not an authorized source")
            if bundle_sources is not None and not rel.startswith("sources/"):
                raise BoundaryViolation("only protected sources may be bundled")
            if bundle_sources is None and preindexed_sources is not None and rel in preindexed_sources:
                return preindexed_sources[rel]

            raw = _read_evidence_bytes(workspace_root, rel, deadline_mono=deadline_mono)
            _check_deadline()
            doc = extract_source_document(raw, filename=Path(rel).name, scan_secrets=True, deadline_mono=deadline_mono)
            headings = [str(h["text"]).strip().lower() for h in doc["parsed"]["headings"]]
            file_meta_cache[rel] = (doc["sha256"], headings)
            source_hashes[rel] = hashlib.sha256(raw).hexdigest()
            if Path(rel).suffix.lower() in _RICH_SOURCE_SUFFIXES:
                structured_text[rel] = doc["text"]
            if bundle_sources is not None:
                bundle_sources[rel] = raw
        except ModelTimeout:
            raise
        except (OSError, BoundaryViolation, SourceEvidenceError, SecretInPayload, ValueError) as err:
            if bundle_sources is not None:
                raise SourceEvidenceError("无法安全读取或完整检查被引用的原文，已拒绝导出证据包。") from err
            file_meta_cache[rel] = None
        return file_meta_cache[rel]

    def _heading_matches(rel: str, target: str, headings_lower: list[str]) -> bool:
        clean_t = target.strip().lstrip("#").strip().lower()
        if not clean_t:
            return True
        if clean_t in headings_lower:
            return True
        if rel not in structured_text:
            return False
        key = (rel, clean_t)
        if key not in anchor_matches:
            anchor_matches[key] = _slice_heading_snippet(structured_text[rel], heading=clean_t, max_chars=1)[2]
        return anchor_matches[key]

    fence_state: tuple[str, int] | None = None
    in_table_body = False
    heading_stack: list[tuple[int, str]] = []
    current_heading = ""
    cited_claim_count = 0
    version_verified_count = 0
    heading_verified_count = 0
    verified_citations = 0
    conflict_count = 0

    for idx, line in enumerate(lines):
        if idx % 128 == 0:
            _check_deadline()
        line_no = idx + 1
        stripped = line.strip()
        if fence_state is not None:
            if _is_fence_close(stripped, fence_state[0], fence_state[1]):
                fence_state = None
            in_table_body = False
            continue
        opened = _parse_fence_open(stripped)
        if opened is not None:
            fence_state = opened
            in_table_body = False
            continue
        if not stripped:
            in_table_body = False
            continue

        if _TABLE_SEP_RE.match(stripped) and "|" in stripped:
            in_table_body = True
            continue

        is_table_row = in_table_body and stripped.startswith("|") and stripped.count("|") >= 2
        if not stripped.startswith("|"):
            in_table_body = False

        # A code example must neither count as evidence nor pull a file into a bundle.
        visible = re.sub(r"(`+)[^`]*\1", "", line) if "`" in line else line
        line_cites = list(_CITE_RE.finditer(visible))
        line_valid_cites = 0
        for m in line_cites:
            parsed = parse_citation_spec(m.group(1))
            rec = {"line": line_no, "raw": m.group(0), **parsed}
            citations.append(rec)
            rel = parsed["path"].replace("\\", "/")
            if "/" not in rel:
                rel = f"sources/{rel}"
            meta = _resolve_file_meta(rel)
            if meta is None:
                broken_citations.append(rec)
                continue
            actual_sha, headings_lower = meta
            is_stale = bool(parsed["short_hash"] and not actual_sha.startswith(parsed["short_hash"]))
            heading_ok = _heading_matches(rel, parsed["heading"], headings_lower)
            if not is_stale:
                version_verified_count += 1
            else:
                stale_citations.append({**rec, "current_hash": short_hash(actual_sha)})
            if heading_ok:
                heading_verified_count += 1
            else:
                missing_heading_citations.append(rec)
            if not is_stale and heading_ok:
                line_valid_cites += 1
        verified_citations += line_valid_cites

        h_match = _HEADING_RE.match(line)
        if h_match:
            lvl = len(h_match.group(1))
            title = h_match.group(2).strip()
            while heading_stack and heading_stack[-1][0] >= lvl:
                heading_stack.pop()
            heading_stack.append((lvl, title))
            current_heading = title
            in_table_body = False
            continue

        has_conflict = "冲突" in stripped or "⚠" in stripped
        if has_conflict:
            conflicts.append({"line": line_no, "heading": current_heading, "text": stripped[:220]})

        task_match = _TASK_RE.match(line)
        has_unresolved_marker = bool(_UNRESOLVED_MARKER_RE.search(stripped))
        if task_match and task_match.group(1) == " ":
            has_unresolved_marker |= not (_HAS_OWNER_RE.search(stripped) and _HAS_DUE_RE.search(stripped))
        if has_unresolved_marker:
            unresolved_items.append({"line": line_no, "heading": current_heading, "text": stripped[:220]})
        if has_conflict or has_unresolved_marker:
            conflict_count += 1

        is_fact_section = any(hint in h_title.lower() for _lvl, h_title in heading_stack for hint in _FACT_HEADING_HINTS)

        bullet_match = _BULLET_RE.match(line)
        if bullet_match:
            claim_text = bullet_match.group(1).strip()
            if line_valid_cites > 0:
                cited_claim_count += 1
            elif (is_fact_section and len(claim_text) >= 6) or (line_cites and line_valid_cites == 0 and len(claim_text) >= 6):
                uncited_claims.append({"line": line_no, "heading": current_heading, "text": claim_text[:200]})
        elif is_table_row:
            cells = [c.strip() for c in stripped.strip("|").split("|") if c.strip()]
            substantive = " ".join(cells)
            if len(substantive) >= 6:
                if line_valid_cites > 0:
                    cited_claim_count += 1
                else:
                    uncited_claims.append({"line": line_no, "heading": current_heading, "text": substantive[:200]})
        elif line_cites or (is_fact_section and not stripped.startswith((">", "|", "#")) and len(stripped) >= 24):
            if line_valid_cites > 0:
                cited_claim_count += 1
            else:
                uncited_claims.append({"line": line_no, "heading": current_heading, "text": stripped[:200]})

    total_checked = cited_claim_count + len(uncited_claims)
    evaluated = total_checked > 0
    return {
        "draft_path": draft_rel_path,
        "citations_count": len(citations),
        "verified_citations": verified_citations,
        "broken_citations_count": len(broken_citations),
        "stale_citations_count": len(stale_citations),
        "missing_heading_count": len(missing_heading_citations),
        "conflict_count": conflict_count,
        "source_file_hashes": source_hashes,
        "cited_claims": cited_claim_count,
        "total_checked_claims": total_checked,
        "evaluated": evaluated,
        "version_verified_count": version_verified_count,
        "heading_verified_count": heading_verified_count,
        "human_verified": False,
        "uncited_claims_count": len(uncited_claims),
        "uncited_claims": uncited_claims[:10],
        "broken_citations": broken_citations[:10],
        "stale_citations": stale_citations[:10],
        "missing_heading_citations": missing_heading_citations[:10],
        "conflicts": conflicts[:10],
        "unresolved_items": unresolved_items[:10],
        "coverage_ratio": round(cited_claim_count / total_checked, 2) if evaluated else None,
    }


# ---------------------------------------------------------------------------
# C05: SQLite FTS5 Incremental Source Index (with transparent fallback_scan)
# ---------------------------------------------------------------------------


def _cjk_augment_text(text: str) -> str:
    """Append space-separated CJK bigrams so SQLite unicode61 FTS5 recalls Chinese substrings fast."""
    bigrams: list[str] = []
    for run in re.findall(r"[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]{2,}", text):
        for i in range(len(run) - 1):
            bigrams.append(run[i : i + 2])
    if not bigrams:
        return text
    return text + "\n" + " ".join(bigrams)


def _build_fts5_match_query(query: str) -> str:
    """Build a safe FTS5 MATCH expression supporting ASCII tokens and CJK substrings."""
    tokens: list[str] = []
    for m in _WORD_OR_CJK_RE.finditer(query.strip()):
        tok = m.group(0)
        if _CJK_CHAR_RE.search(tok):
            if len(tok) == 1:
                tokens.append(f'"{tok}"')
            else:
                for i in range(len(tok) - 1):
                    tokens.append(f'"{tok[i : i + 2]}"')
        else:
            clean_tok = tok.replace('"', "")
            if clean_tok:
                tokens.append(f'"{clean_tok}"')
    # Deduplicate preserving order, limit token count to keep query fast.
    deduped = list(dict.fromkeys(tokens))[:16]
    return " AND ".join(deduped)


def sqlite_fts5_available() -> bool:
    """Probe whether the active Python SQLite build supports FTS5."""
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE VIRTUAL TABLE _fts5_probe USING fts5(content, tokenize='unicode61')")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        if conn is not None:
            conn.close()


class SourceIndex:
    """Incremental SQLite FTS5 source index with automatic `fallback_scan` degradation.

    Lives in `<workspace_root>/.service/source_index.db` as a rebuildable cache so
    the main event-store schema stays untouched and backup/restore can verify or rebuild it.
    """

    def __init__(
        self,
        workspace_root: Path,
        *,
        db_path: Path | None = None,
        blob_store: Any = None,
        force_fallback: bool = False,
    ) -> None:
        from daedalus.application.backup import validate_source_index_path

        self.workspace_root = Path(workspace_root).resolve()
        self.db_path = validate_source_index_path(
            self.workspace_root,
            db_path=Path(db_path) if db_path is not None else None,
        )
        self.blob_store = blob_store
        self._force_fallback = bool(force_fallback)
        self.index_engine: str = "fallback_scan"
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with suppress(sqlite3.OperationalError):
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
        if os.name == "posix":
            with suppress(OSError):
                os.chmod(self.db_path.parent, 0o700)
                if self.db_path.exists():
                    os.chmod(self.db_path, 0o600)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS source_index_files (
                rel_path TEXT PRIMARY KEY,
                mtime_ns INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                content_sha256 TEXT NOT NULL,
                format TEXT NOT NULL,
                anchors_json TEXT NOT NULL,
                chunk_manifest_json TEXT NOT NULL,
                indexed_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS source_index_segments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rel_path TEXT NOT NULL,
                anchor TEXT NOT NULL,
                line_start INTEGER NOT NULL,
                raw_text TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_src_seg_rel ON source_index_segments(rel_path)"
        )
        if not self._force_fallback:
            try:
                self._conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS source_fts USING fts5(
                        rel_path UNINDEXED,
                        anchor UNINDEXED,
                        content,
                        tokenize='unicode61'
                    )
                    """
                )
                self.index_engine = "fts5"
            except sqlite3.OperationalError:
                self.index_engine = "fallback_scan"
        else:
            self.index_engine = "fallback_scan"
        self._conn.commit()

    def close(self) -> None:
        with suppress(Exception):
            self._conn.close()

    def __enter__(self) -> SourceIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get_file_record(self, rel_path: str) -> dict[str, Any] | None:
        norm = normalize_path(rel_path)
        row = self._conn.execute(
            """
            SELECT rel_path, mtime_ns, size_bytes, content_sha256, format,
                   anchors_json, chunk_manifest_json, indexed_at
            FROM source_index_files
            WHERE rel_path = ?
            """,
            (norm,),
        ).fetchone()
        if row is None:
            return None
        return {
            "rel_path": str(row["rel_path"]),
            "mtime_ns": int(row["mtime_ns"]),
            "size_bytes": int(row["size_bytes"]),
            "content_sha256": str(row["content_sha256"]),
            "short_hash": short_hash(str(row["content_sha256"])),
            "format": str(row["format"]),
            "anchors": json.loads(str(row["anchors_json"] or "[]")),
            "chunk_manifest": json.loads(str(row["chunk_manifest_json"] or "null")),
            "indexed_at": str(row["indexed_at"]),
        }

    def _split_segments(self, text: str) -> list[tuple[str, int, str]]:
        """Split extracted text into `(anchor, line_start, raw_segment_text)` units."""
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        segments: list[tuple[str, int, str]] = []
        cur_anchor = ""
        cur_start = 1
        buf: list[str] = []
        buf_chars = 0

        def _flush() -> None:
            nonlocal buf, buf_chars
            if buf:
                joined = "\n".join(buf).strip()
                if joined:
                    segments.append((cur_anchor, cur_start, joined))
                buf = []
                buf_chars = 0

        for idx, line in enumerate(lines):
            line_no = idx + 1
            h_m = _HEADING_RE.match(line)
            if h_m:
                _flush()
                cur_anchor = h_m.group(2).strip()[:160]
                cur_start = line_no
                buf = [line]
                buf_chars = len(line)
                continue
            if not buf:
                cur_start = line_no
            buf.append(line)
            buf_chars += len(line) + 1
            if buf_chars >= 4096:
                _flush()
                cur_start = line_no + 1
        _flush()
        return segments

    def sync(self, *, include_drafts: bool = False) -> dict[str, Any]:
        """Incrementally sync workspace sources using `(rel_path, mtime_ns, size_bytes)` change detection."""
        t0 = time.perf_counter()
        root = self.workspace_root
        if not root.is_dir():
            return {
                "index_engine": self.index_engine,
                "scanned": 0,
                "indexed": 0,
                "skipped": 0,
                "removed": 0,
                "rejected": [],
                "total_files": 0,
                "elapsed_ms": 0.0,
            }

        existing: dict[str, tuple[int, int]] = {
            str(r["rel_path"]): (int(r["mtime_ns"]), int(r["size_bytes"]))
            for r in self._conn.execute("SELECT rel_path, mtime_ns, size_bytes FROM source_index_files").fetchall()
        }
        seen_paths: set[str] = set()
        scanned = 0
        indexed = 0
        skipped = 0
        rejected: list[dict[str, str]] = []
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        with self._conn:
            # Use os.scandir with explicit symlink rejection instead of os.walk + per-file Path.resolve()
            # so unchanged files skip in O(1) lstat time (meeting >=80% incremental sync speedup on 500+ docs).
            dir_stack: list[tuple[str, str]] = [(str(root), "")]
            while dir_stack:
                cur_dir, dir_rel = dir_stack.pop()
                try:
                    with os.scandir(cur_dir) as it:
                        dir_entries = sorted(it, key=lambda e: e.name)
                except OSError:
                    continue
                sub_dirs: list[tuple[str, str]] = []
                for entry in dir_entries:
                    fname = entry.name
                    if fname.startswith("."):
                        continue
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if fname not in _IGNORED_DIRS:
                                sub_rel = f"{dir_rel}/{fname}" if dir_rel else fname
                                sub_dirs.append((entry.path, sub_rel))
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                    except OSError:
                        continue

                    suffix = os.path.splitext(fname)[1].lower()
                    if suffix not in _SOURCE_SUFFIXES:
                        continue
                    rel = f"{dir_rel}/{fname}" if dir_rel else fname
                    is_draft = rel.startswith(("drafts/", "reports/"))
                    if is_draft and not include_drafts:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue

                    sig = (int(st.st_mtime_ns), int(st.st_size))
                    if existing.get(rel) == sig:
                        scanned += 1
                        seen_paths.add(rel)
                        skipped += 1
                        continue

                    norm_rel = normalize_path(rel)
                    if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel):
                        continue

                    rel = norm_rel
                    scanned += 1
                    seen_paths.add(rel)

                    try:
                        raw_bytes, st_open = safe_read_bounded_file(root, rel, check_policy=True)
                        sig = (int(st_open.st_mtime_ns), int(st_open.st_size))
                        doc = extract_source_document(raw_bytes, filename=fname, scan_secrets=True)
                    except (SourceEvidenceError, SecretInPayload, BoundaryViolation, OSError) as err:
                        rejected.append({"path": rel, "reason": str(err)})
                        # Ensure any previously indexed version of a now-rejected file is removed.
                        if rel in existing:
                            self._conn.execute("DELETE FROM source_index_files WHERE rel_path = ?", (rel,))
                            self._conn.execute("DELETE FROM source_index_segments WHERE rel_path = ?", (rel,))
                            if self.index_engine == "fts5":
                                self._conn.execute("DELETE FROM source_fts WHERE rel_path = ?", (rel,))
                        continue

                    text = doc["text"]
                    full_sha = doc["sha256"]
                    anchors = [h["text"] for h in doc["parsed"]["headings"][:60]]
                    chunk_manifest = None
                    if self.blob_store is not None and len(text.encode("utf-8")) > CHUNK_THRESHOLD_BYTES:
                        chunk_manifest = chunk_document_to_blobs(rel, text, self.blob_store)

                    self._conn.execute("DELETE FROM source_index_segments WHERE rel_path = ?", (rel,))
                    if self.index_engine == "fts5":
                        self._conn.execute("DELETE FROM source_fts WHERE rel_path = ?", (rel,))

                    segments = self._split_segments(text)
                    if segments:
                        fts_rows: list[tuple[int, str, str, str]] = []
                        db_cur = self._conn.cursor()
                        for anch, l_start, raw_seg in segments:
                            db_cur.execute(
                                "INSERT INTO source_index_segments (rel_path, anchor, line_start, raw_text) VALUES (?, ?, ?, ?)",
                                (rel, anch, l_start, raw_seg),
                            )
                            seg_id = int(db_cur.lastrowid or 0)
                            if self.index_engine == "fts5" and seg_id > 0:
                                fts_rows.append((seg_id, rel, anch, _cjk_augment_text(raw_seg)))
                        if fts_rows:
                            self._conn.executemany(
                                "INSERT INTO source_fts (rowid, rel_path, anchor, content) VALUES (?, ?, ?, ?)",
                                fts_rows,
                            )

                    self._conn.execute(
                        """
                        INSERT INTO source_index_files (
                            rel_path, mtime_ns, size_bytes, content_sha256, format,
                            anchors_json, chunk_manifest_json, indexed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(rel_path) DO UPDATE SET
                            mtime_ns=excluded.mtime_ns,
                            size_bytes=excluded.size_bytes,
                            content_sha256=excluded.content_sha256,
                            format=excluded.format,
                            anchors_json=excluded.anchors_json,
                            chunk_manifest_json=excluded.chunk_manifest_json,
                            indexed_at=excluded.indexed_at
                        """,
                        (
                            rel,
                            sig[0],
                            sig[1],
                            full_sha,
                            doc["format"],
                            json.dumps(anchors, ensure_ascii=False),
                            json.dumps(chunk_manifest, ensure_ascii=False),
                            now_iso,
                        ),
                    )
                    indexed += 1
                if sub_dirs:
                    dir_stack.extend(reversed(sub_dirs))

            removed = 0
            stale_paths = set(existing) - seen_paths
            for gone in stale_paths:
                self._conn.execute("DELETE FROM source_index_files WHERE rel_path = ?", (gone,))
                self._conn.execute("DELETE FROM source_index_segments WHERE rel_path = ?", (gone,))
                if self.index_engine == "fts5":
                    self._conn.execute("DELETE FROM source_fts WHERE rel_path = ?", (gone,))
                removed += 1

        total_files = int(self._conn.execute("SELECT COUNT(*) FROM source_index_files").fetchone()[0])
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "index_engine": self.index_engine,
            "scanned": scanned,
            "indexed": indexed,
            "skipped": skipped,
            "removed": removed,
            "rejected": rejected,
            "total_files": total_files,
            "elapsed_ms": elapsed_ms,
        }

    def search(
        self,
        query: str,
        *,
        max_results: int = 25,
        auto_sync: bool = False,
    ) -> dict[str, Any]:
        """Search indexed workspace sources using FTS5 or transparent `fallback_scan`."""
        q = str(query or "").strip()
        if not q:
            return {"index_engine": self.index_engine, "query": q, "count": 0, "hits": [], "elapsed_ms": 0.0}
        if auto_sync:
            self.sync()
        else:
            row_count = int(self._conn.execute("SELECT COUNT(*) FROM source_index_files").fetchone()[0])
            if row_count == 0:
                self.sync()

        t0 = time.perf_counter()
        cap = max(1, min(int(max_results), 100))
        needle = q.lower()
        hits: list[dict[str, Any]] = []

        if self.index_engine == "fts5":
            fts_q = _build_fts5_match_query(q)
            if fts_q:
                try:
                    rows = self._conn.execute(
                        """
                        SELECT f.rel_path, f.anchor, s.line_start, s.raw_text, meta.content_sha256
                        FROM source_fts f
                        JOIN source_index_segments s ON s.id = f.rowid
                        JOIN source_index_files meta ON meta.rel_path = f.rel_path
                        WHERE source_fts MATCH ?
                        ORDER BY bm25(source_fts)
                        LIMIT ?
                        """,
                        (fts_q, cap * 3),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            else:
                rows = []

            seen_hit: set[tuple[str, str, int]] = set()
            for r in rows:
                rel_p = str(r["rel_path"])
                anch = str(r["anchor"])
                raw_seg = str(r["raw_text"])
                base_line = int(r["line_start"])
                sh = short_hash(str(r["content_sha256"]))
                # Find the exact matching line inside the segment when possible.
                matched_line_no = base_line
                excerpt = ""
                for offset, ln in enumerate(raw_seg.split("\n")):
                    if needle in ln.lower():
                        matched_line_no = base_line + offset
                        excerpt = ln.strip()[:260]
                        break
                if not excerpt:
                    # Token-level FTS5 match (multi-word query across lines)
                    excerpt = raw_seg.replace("\n", " ").strip()[:260]
                hkey = (rel_p, anch, matched_line_no)
                if hkey in seen_hit:
                    continue
                seen_hit.add(hkey)
                cite_target = f"{rel_p}#{anch}" if anch else rel_p
                hits.append(
                    {
                        "path": rel_p,
                        "heading": anch,
                        "line": matched_line_no,
                        "excerpt": redact_text(excerpt),
                        "short_hash": sh,
                        "cite_tag": f"[来源: {cite_target} @{sh}]",
                    }
                )
                if len(hits) >= cap:
                    break
        else:
            # Transparent fallback_scan when SQLite FTS5 is unavailable.
            rows = self._conn.execute(
                """
                SELECT s.rel_path, s.anchor, s.line_start, s.raw_text, meta.content_sha256
                FROM source_index_segments s
                JOIN source_index_files meta ON meta.rel_path = s.rel_path
                """
            ).fetchall()
            for r in rows:
                raw_seg = str(r["raw_text"])
                if needle not in raw_seg.lower():
                    continue
                rel_p = str(r["rel_path"])
                anch = str(r["anchor"])
                base_line = int(r["line_start"])
                sh = short_hash(str(r["content_sha256"]))
                for offset, ln in enumerate(raw_seg.split("\n")):
                    if needle in ln.lower():
                        cite_target = f"{rel_p}#{anch}" if anch else rel_p
                        hits.append(
                            {
                                "path": rel_p,
                                "heading": anch,
                                "line": base_line + offset,
                                "excerpt": redact_text(ln.strip()[:260]),
                                "short_hash": sh,
                                "cite_tag": f"[来源: {cite_target} @{sh}]",
                            }
                        )
                        if len(hits) >= cap:
                            break
                if len(hits) >= cap:
                    break

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "index_engine": self.index_engine,
            "query": q,
            "count": len(hits),
            "hits": hits,
            "elapsed_ms": elapsed_ms,
        }


def clear_source_index(workspace_root: Path) -> bool:
    """Remove the rebuildable `.service/source_index.db` cache (e.g. after restore)."""
    db = Path(workspace_root).resolve() / ".service" / "source_index.db"
    removed = False
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db}{suffix}")
        if p.exists():
            with suppress(OSError):
                p.unlink()
                removed = True
    return removed


# ---------------------------------------------------------------------------
# C07: Zero-Dependency 6-Format Deliverable Export (html/md/docx/xlsx/ics/zip)
# ---------------------------------------------------------------------------

SUPPORTED_EXPORT_FORMATS = frozenset({"html", "md", "docx", "xlsx", "ics", "zip"})
_EXPORT_DATE_RE = re.compile(r"(?<!\d)(20\d{2})[-/](\d{1,2})[-/](\d{1,2})(?!\d)")


def _authorize_evidence_path(rel: str, writable_paths: tuple[str, ...] = ()) -> None:
    """Check the logical name before any filesystem operation, including metadata lookup."""
    from daedalus.security.outbound import assert_outbound_clean

    parts = rel.split("/")
    if (
        not rel
        or rel.startswith("~")
        or any(not p or p.startswith(".") or p.strip() != p or p.casefold() in _IGNORED_DIRS for p in parts)
        or re.search(r'[:\\\x00-\x1f\x7f]', rel)
        or matches_any(ALWAYS_DENIED_PATHS, rel, case_sensitive=False)
        or Path(rel).suffix.lower() in _DISALLOWED_SOURCE_SUFFIXES
        or (writable_paths and not matches_any(writable_paths, rel))
    ):
        raise BoundaryViolation("evidence path outside authorized workspace scope")
    assert_outbound_clean(rel, where="evidence_path")


def _read_evidence_bytes(
    root: Path,
    rel: str,
    writable_paths: tuple[str, ...] = (),
    *,
    deadline_mono: float | None = None,
) -> bytes:
    """Open beneath the workspace by descriptor; never follow even an exchanged parent link."""
    _authorize_evidence_path(rel, writable_paths)
    validate_storage_path(root, directory=True)
    limit = MAX_OOXML_ARCHIVE_BYTES if Path(rel).suffix.lower() in _OOXML_SUFFIXES else MAX_TEXT_EXTRACT_BYTES
    raw, _info = safe_read_bounded_file(
        root,
        rel,
        max_bytes=limit,
        check_policy=True,
        deadline_mono=deadline_mono,
    )
    return raw


class ExportDraft:
    """One checked in-memory version for grading and rendering. No renderer reopens a path."""

    def __init__(
        self,
        root: Path,
        path: str,
        *,
        writable_paths: tuple[str, ...],
        strip_citations: bool,
        bundle: bool,
    ) -> None:
        from daedalus.security.outbound import assert_outbound_clean

        self.path = path.replace("\\", "/")
        if not self.path.startswith("drafts/") or Path(self.path).suffix.lower() not in {".md", ".markdown", ".txt"}:
            raise BoundaryViolation("export requires a text draft under drafts/")
        raw = _read_evidence_bytes(root, self.path, writable_paths)
        raw_text = raw.decode("utf-8")
        if not raw_text.strip() or "\x00" in raw_text:
            raise SourceEvidenceError("export requires a nonempty UTF-8 draft")
        assert_outbound_clean(raw_text, where="export_draft")
        self.raw_text = raw_text
        self.raw_sha256 = hashlib.sha256(raw).hexdigest()
        self.sources: dict[str, bytes] = {}
        self.audit = audit_draft_evidence(root, self.path, raw_text, bundle_sources=self.sources if bundle else None)
        if strip_citations:
            text = _strip_citations_from_markdown(raw_text)
            assert_outbound_clean(text, where="export_rendered")
            raw = text.encode("utf-8")
        else:
            text = raw_text
        self.text = text
        self.raw = raw


def _xml_escape(text: str) -> str:
    # Strip invalid XML 1.0 control characters before escaping.
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", text)
    return (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _strip_citations_from_markdown(text: str) -> str:
    return _CITE_RE.sub("", text)


def _sanitize_download_stem(rel_path: str) -> str:
    stem = Path(rel_path).stem or "deliverable"
    safe = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+", "_", stem).strip("._") or "deliverable"
    return safe[:80]


def _extract_markdown_tables(text: str) -> list[list[list[str]]]:
    lines = text.replace("\r\n", "\n").split("\n")
    tables: list[list[list[str]]] = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i].strip()
        if (
            ln.startswith("|")
            and i + 1 < n
            and _TABLE_SEP_RE.match(lines[i + 1].strip())
            and "|" in lines[i + 1]
        ):
            header = [c.strip() for c in ln.strip("|").split("|")]
            rows = [header]
            i += 2
            while i < n and lines[i].strip().startswith("|") and "|" in lines[i]:
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            tables.append(rows)
            continue
        i += 1
    return tables


def _render_export_html(
    draft_text: str,
    *,
    title: str,
    truth_seal: dict[str, Any] | None = None,
) -> bytes:
    """Render self-contained offline HTML (zero scripts, zero external links, XSS-escaped)."""
    seal = truth_seal or {}
    seal_grade = _html.escape(str(seal.get("seal_grade") or "GENERATED"))
    seal_label = _html.escape(str(seal.get("seal_label") or seal_grade))
    cov_pct = f"{round(float(seal.get('evidence_coverage_ratio') or 0.0) * 100)}%"
    broken_n = int(seal.get("broken_citations_count") or 0)
    stale_n = int(seal.get("stale_citations_count") or 0)
    conflict_n = int(seal.get("conflict_count") or 0)
    seal_digest = _html.escape(str(seal.get("seal_digest") or "")[:16])

    body_parts: list[str] = []
    lines = draft_text.replace("\r\n", "\n").split("\n")
    in_list = False
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        if not stripped:
            if in_list:
                body_parts.append("</ul>")
                in_list = False
            i += 1
            continue
        h_m = _HEADING_RE.match(ln)
        if h_m:
            if in_list:
                body_parts.append("</ul>")
                in_list = False
            lvl = min(6, max(1, len(h_m.group(1))))
            body_parts.append(f"<h{lvl}>{_html.escape(h_m.group(2).strip())}</h{lvl}>")
            i += 1
            continue
        if (
            stripped.startswith("|")
            and i + 1 < n
            and _TABLE_SEP_RE.match(lines[i + 1].strip())
            and "|" in lines[i + 1]
        ):
            if in_list:
                body_parts.append("</ul>")
                in_list = False
            header = [c.strip() for c in stripped.strip("|").split("|")]
            body_parts.append("<table><thead><tr>" + "".join(f"<th>{_html.escape(c)}</th>" for c in header) + "</tr></thead><tbody>")
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                body_parts.append("<tr>" + "".join(f"<td>{_html.escape(c)}</td>" for c in cells) + "</tr>")
                i += 1
            body_parts.append("</tbody></table>")
            continue
        b_m = _BULLET_RE.match(ln)
        if b_m:
            if not in_list:
                body_parts.append("<ul>")
                in_list = True
            body_parts.append(f"<li>{_html.escape(b_m.group(1).strip())}</li>")
            i += 1
            continue
        if in_list:
            body_parts.append("</ul>")
            in_list = False
        body_parts.append(f"<p>{_html.escape(stripped)}</p>")
        i += 1
    if in_list:
        body_parts.append("</ul>")

    doc_html = (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{_html.escape(title)}</title>\n"
        "<style>"
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
        "max-width:860px;margin:2rem auto;padding:0 1.25rem;line-height:1.65;color:#1e293b;background:#f8fafc}"
        ".seal{border:1px solid #cbd5e1;border-radius:12px;padding:1rem 1.25rem;background:#ffffff;margin-bottom:1.5rem}"
        ".seal-title{font-weight:700;font-size:0.95rem;margin-bottom:0.35rem}"
        ".seal-meta{font-size:0.85rem;color:#475569}"
        "main{background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:1.5rem}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #cbd5e1;padding:0.45rem 0.65rem;text-align:left}"
        "th{background:#f1f5f9}"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '<section class="seal">'
        f'<div class="seal-title">Dae-Wings 真相验真印章：{seal_label}（{seal_grade}）</div>'
        f'<div class="seal-meta">覆盖率：{cov_pct} · 断链：{broken_n} · 过期：{stale_n} · 冲突：{conflict_n} · 摘要：{seal_digest}</div>'
        "</section>\n"
        "<main>\n"
        + "\n".join(body_parts)
        + "\n</main>\n</body>\n</html>\n"
    )
    return doc_html.encode("utf-8")


def _render_export_docx(draft_text: str) -> bytes:
    """Build a valid pure-stdlib OOXML `.docx` package round-trip readable by `extract_docx_bytes`."""
    lines = draft_text.replace("\r\n", "\n").split("\n")
    body_xml: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        if not stripped:
            i += 1
            continue
        h_m = _HEADING_RE.match(ln)
        if h_m:
            lvl = min(6, max(1, len(h_m.group(1))))
            txt = _xml_escape(h_m.group(2).strip())
            body_xml.append(
                f'<w:p><w:pPr><w:pStyle w:val="Heading{lvl}"/></w:pPr><w:r><w:t>{txt}</w:t></w:r></w:p>'
            )
            i += 1
            continue
        if (
            stripped.startswith("|")
            and i + 1 < n
            and _TABLE_SEP_RE.match(lines[i + 1].strip())
            and "|" in lines[i + 1]
        ):
            rows_xml: list[str] = []
            header = [c.strip() for c in stripped.strip("|").split("|")]
            rows_xml.append(
                "<w:tr>"
                + "".join(f"<w:tc><w:p><w:r><w:t>{_xml_escape(c)}</w:t></w:r></w:p></w:tc>" for c in header)
                + "</w:tr>"
            )
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                rows_xml.append(
                    "<w:tr>"
                    + "".join(f"<w:tc><w:p><w:r><w:t>{_xml_escape(c)}</w:t></w:r></w:p></w:tc>" for c in cells)
                    + "</w:tr>"
                )
                i += 1
            body_xml.append("<w:tbl>" + "".join(rows_xml) + "</w:tbl>")
            continue
        body_xml.append(f'<w:p><w:r><w:t xml:space="preserve">{_xml_escape(stripped)}</w:t></w:r></w:p>')
        i += 1

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>"
        + "".join(body_xml)
        + "</w:body></w:document>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def _index_to_col_letters(idx: int) -> str:
    n = idx + 1
    out = ""
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out = chr(ord("A") + rem) + out
    return out


def _build_xlsx_sheet_xml(rows: list[list[str]]) -> str:
    row_xml_parts: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            col_ref = f"{_index_to_col_letters(c_idx)}{r_idx}"
            cells_xml.append(f'<c r="{col_ref}" t="inlineStr"><is><t>{_xml_escape(val)}</t></is></c>')
        row_xml_parts.append(f'<row r="{r_idx}">' + "".join(cells_xml) + "</row>")
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        + "".join(row_xml_parts)
        + "</sheetData></worksheet>"
    )


def _render_export_xlsx(draft_text: str, *, truth_seal: dict[str, Any] | None = None) -> bytes:
    """Build a valid pure-stdlib OOXML `.xlsx` package round-trip readable by `extract_xlsx_bytes`."""
    tables = _extract_markdown_tables(draft_text)
    sheet1_rows: list[list[str]] = []
    if tables:
        for t_idx, tbl in enumerate(tables):
            if t_idx > 0:
                sheet1_rows.append([""])
            sheet1_rows.extend(tbl)
    else:
        parsed = parse_markdown_document(draft_text)
        if parsed["open_tasks"]:
            sheet1_rows.append(["Line", "Section", "Task"])
            for tk in parsed["open_tasks"]:
                sheet1_rows.append([str(tk["line"]), str(tk["heading"]), str(tk["text"])])
        else:
            sheet1_rows.append(["Line", "Content"])
            for l_no, ln in enumerate(draft_text.replace("\r\n", "\n").split("\n"), start=1):
                if ln.strip():
                    sheet1_rows.append([str(l_no), ln.strip()])

    sheets: list[tuple[str, str]] = [("Deliverable", _build_xlsx_sheet_xml(sheet1_rows))]
    if truth_seal:
        seal_rows = [["Metric", "Value"]]
        for k in (
            "mission_id",
            "draft_path",
            "seal_grade",
            "verification_status",
            "evidence_coverage_ratio",
            "verified_citations",
            "total_citations",
            "broken_citations_count",
            "stale_citations_count",
            "conflict_count",
            "seal_digest",
        ):
            if k in truth_seal:
                seal_rows.append([k, str(truth_seal[k])])
        sheets.append(("TruthSeal", _build_xlsx_sheet_xml(seal_rows)))

    sheet_overrides = "".join(
        f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        for i in range(1, len(sheets) + 1)
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        + sheet_overrides
        + "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    wb_sheets_xml = "".join(
        f'<sheet name="{_xml_escape(name)}" sheetId="{i}" r:id="rId{i}"/>'
        for i, (name, _) in enumerate(sheets, start=1)
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{wb_sheets_xml}</sheets></workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(
            f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{i}.xml"/>'
            for i in range(1, len(sheets) + 1)
        )
        + "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        for i, (_, xml_str) in enumerate(sheets, start=1):
            zf.writestr(f"xl/worksheets/sheet{i}.xml", xml_str)
    return buf.getvalue()


def _ics_escape(val: str) -> str:
    return (
        str(val or "")
        .replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
    )


def _ics_fold_line(line: str) -> str:
    raw = line.encode("utf-8")
    if len(raw) <= 75:
        return line
    out: list[str] = []
    pos = 0
    first = True
    while pos < len(raw):
        limit = 75 if first else 74
        chunk = raw[pos : pos + limit]
        while chunk:
            try:
                decoded = chunk.decode("utf-8")
                break
            except UnicodeDecodeError:
                chunk = chunk[:-1]
        else:
            decoded = raw[pos : pos + limit].decode("utf-8", errors="ignore")
        out.append(decoded if first else (" " + decoded))
        pos += max(len(chunk), 1)
        first = False
    return "\r\n".join(out)


def _render_export_ics(
    draft_text: str,
    *,
    draft_path: str,
    commitments: list[dict[str, Any]] | None = None,
) -> bytes:
    """Render RFC 5545 `text/calendar` containing VEVENT/VTODO items from draft tasks & commitments."""
    now_stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    lines: list[str] = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Dae-Wings//Deliverable Export//EN",
        "CALSCALE:GREGORIAN",
    ]
    items_added = 0

    for idx, raw_ln in enumerate(draft_text.replace("\r\n", "\n").split("\n"), start=1):
        t_m = _TASK_RE.match(raw_ln)
        if not t_m:
            continue
        done = t_m.group(1).lower() == "x"
        summary = t_m.group(2).strip()
        uid = f"draft-{hashlib.sha256(f'{draft_path}:{idx}:{summary}'.encode()).hexdigest()[:16]}@daewings.local"
        dm = _EXPORT_DATE_RE.search(summary)
        if dm:
            dt_val = f"{int(dm.group(1)):04d}{int(dm.group(2)):02d}{int(dm.group(3)):02d}"
            lines.extend(
                [
                    "BEGIN:VEVENT",
                    f"UID:{uid}",
                    f"DTSTAMP:{now_stamp}",
                    f"DTSTART;VALUE=DATE:{dt_val}",
                    f"SUMMARY:{_ics_escape(summary)}",
                    f"STATUS:{'CONFIRMED' if not done else 'CANCELLED'}",
                    "END:VEVENT",
                ]
            )
        else:
            lines.extend(
                [
                    "BEGIN:VTODO",
                    f"UID:{uid}",
                    f"DTSTAMP:{now_stamp}",
                    f"SUMMARY:{_ics_escape(summary)}",
                    f"STATUS:{'COMPLETED' if done else 'NEEDS-ACTION'}",
                    "END:VTODO",
                ]
            )
        items_added += 1

    for c in commitments or []:
        cid = str(c.get("commitment_id") or c.get("id") or hashlib.sha256(str(c).encode("utf-8")).hexdigest()[:12])
        title = str(c.get("title") or "Follow-up").strip()
        due_str = str(c.get("due_at") or "")
        dm = _EXPORT_DATE_RE.search(due_str)
        if dm:
            dt_val = f"{int(dm.group(1)):04d}{int(dm.group(2)):02d}{int(dm.group(3)):02d}"
            lines.extend(
                [
                    "BEGIN:VEVENT",
                    f"UID:commit-{cid}@daewings.local",
                    f"DTSTAMP:{now_stamp}",
                    f"DTSTART;VALUE=DATE:{dt_val}",
                    f"SUMMARY:{_ics_escape(title)}",
                    "END:VEVENT",
                ]
            )
        else:
            lines.extend(
                [
                    "BEGIN:VTODO",
                    f"UID:commit-{cid}@daewings.local",
                    f"DTSTAMP:{now_stamp}",
                    f"SUMMARY:{_ics_escape(title)}",
                    "STATUS:NEEDS-ACTION",
                    "END:VTODO",
                ]
            )
        items_added += 1

    if items_added == 0:
        uid = f"review-{hashlib.sha256(draft_path.encode('utf-8')).hexdigest()[:16]}@daewings.local"
        lines.extend(
            [
                "BEGIN:VTODO",
                f"UID:{uid}",
                f"DTSTAMP:{now_stamp}",
                f"SUMMARY:{_ics_escape(f'审阅交付草稿：{draft_path}')}",
                "STATUS:NEEDS-ACTION",
                "END:VTODO",
            ]
        )

    lines.append("END:VCALENDAR")
    folded = "\r\n".join(_ics_fold_line(ln) for ln in lines) + "\r\n"
    return folded.encode("utf-8")


def _render_export_zip_bundle(
    *,
    draft_text_for_bundle: str,
    checked_sources: dict[str, bytes],
    truth_seal: dict[str, Any],
) -> bytes:
    """Build a self-verifying `.zip` evidence bundle strictly from the checked in-memory snapshot."""
    from daedalus.security.outbound import assert_outbound_clean

    bundle_files: dict[str, bytes] = {}
    bundle_files["draft.md"] = draft_text_for_bundle.encode("utf-8")

    for norm_rel, raw_src in sorted(checked_sources.items()):
        arc_path = norm_rel if norm_rel.startswith("sources/") else f"sources/{norm_rel}"
        bundle_files[arc_path] = raw_src

    seal_bytes = (json.dumps(truth_seal, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    assert_outbound_clean(seal_bytes.decode("utf-8"), where="export_zip_truth_seal")
    bundle_files["truth_seal.json"] = seal_bytes

    manifest_lines = [
        f"{hashlib.sha256(bundle_files[k]).hexdigest()}  {k}"
        for k in sorted(bundle_files)
    ]
    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arc_path in sorted(bundle_files):
            zf.writestr(arc_path, bundle_files[arc_path])
        zf.writestr("manifest.sha256", manifest_bytes)
    return buf.getvalue()


def export_draft_deliverable(
    workspace_root: Path,
    rel_path: str,
    fmt: str,
    *,
    strip_citations: bool = False,
    truth_seal: dict[str, Any] | None = None,
    commitments: list[dict[str, Any]] | None = None,
    writable_paths: tuple[str, ...] = (),
    export_draft: ExportDraft | None = None,
) -> tuple[bytes, str, str]:
    """Export a workspace draft into `html|md|docx|xlsx|ics|zip` from ONE immutable checked snapshot."""
    from daedalus.security.outbound import assert_outbound_clean

    clean_fmt = str(fmt or "").strip().lower()
    if clean_fmt not in SUPPORTED_EXPORT_FORMATS:
        raise SourceEvidenceError(f"不支持的导出格式：{fmt!r}（支持：{', '.join(sorted(SUPPORTED_EXPORT_FORMATS))}）")

    root = workspace_root.resolve()
    draft = (
        export_draft
        if export_draft is not None
        else ExportDraft(
            root,
            rel_path,
            writable_paths=writable_paths,
            strip_citations=strip_citations,
            bundle=(clean_fmt == "zip"),
        )
    )
    norm_rel = draft.path
    export_text = draft.text
    safe_stem = _sanitize_download_stem(norm_rel)
    seal = dict(truth_seal) if truth_seal else {
        "draft_path": norm_rel,
        "seal_grade": "GENERATED",
        "seal_label": "已生成",
        "verification_status": "VERIFIED",
        "evidence_coverage_ratio": 0.0,
        "broken_citations_count": 0,
        "stale_citations_count": 0,
        "conflict_count": 0,
        "seal_digest": hashlib.sha256(export_text.encode("utf-8")).hexdigest(),
    }

    if clean_fmt == "md":
        return export_text.encode("utf-8"), "text/markdown; charset=utf-8", f"{safe_stem}.md"
    if clean_fmt == "html":
        payload = _render_export_html(export_text, title=safe_stem, truth_seal=seal)
        assert_outbound_clean(payload.decode("utf-8"), where="export_html")
        return payload, "text/html; charset=utf-8", f"{safe_stem}.html"
    if clean_fmt == "docx":
        payload = _render_export_docx(export_text)
        return (
            payload,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            f"{safe_stem}.docx",
        )
    if clean_fmt == "xlsx":
        payload = _render_export_xlsx(export_text, truth_seal=seal)
        return (
            payload,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            f"{safe_stem}.xlsx",
        )
    if clean_fmt == "ics":
        payload = _render_export_ics(export_text, draft_path=norm_rel, commitments=commitments)
        assert_outbound_clean(payload.decode("utf-8"), where="export_ics")
        return payload, "text/calendar; charset=utf-8", f"{safe_stem}.ics"
    payload = _render_export_zip_bundle(
        draft_text_for_bundle=export_text,
        checked_sources=draft.sources,
        truth_seal=seal,
    )
    return payload, "application/zip", f"{safe_stem}_evidence_bundle.zip"
