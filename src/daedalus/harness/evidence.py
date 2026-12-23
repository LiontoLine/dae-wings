"""Source provenance, Obsidian URI resolution, and draft evidence auditing for Dae-Wings.

Separates dated, cited project facts (`sources/` & authorized read-only Markdown notes)
from mutable drafts (`drafts/`) and revocable user style preferences (`PersonalMemoryStore`).
All operations are strictly local, deterministic, zero-dependency, and symlink/traversal safe.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import html as _html
import io
import json
import os
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
import zipfile
from contextlib import suppress
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote

from daedalus.errors import BoundaryViolation, DaedalusError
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
_CITE_RE = re.compile(r"\[(?:来源|Source)\s*[:：]\s*([^\]\n]{1,180})\]")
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


def sanitize_source_filename(raw_name: str) -> str:
    """Return a safe flat filename for `sources/<name>`, refusing traversal and secret files."""
    raw = str(raw_name or "").replace("\\", "/").strip()
    if not raw or "\x00" in raw:
        raise SourceEvidenceError("文件名不能为空或包含非法字符")
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    clean = raw.strip()
    if not clean or clean in {".", ".."} or clean.startswith("."):
        raise SourceEvidenceError(f"不允许上传隐藏文件或非法文件名：{raw_name!r}")
    if ".." in clean or len(clean) > 120:
        raise SourceEvidenceError(f"文件名不合法或过长：{raw_name!r}")
    # Keep letters, digits, CJK, spaces, dashes, underscores, dots.
    clean = re.sub(r"[^\w\u4e00-\u9fff.\- ]+", "_", clean).strip()
    if not clean or clean.startswith("."):
        raise SourceEvidenceError(f"清理后的文件名无效：{raw_name!r}")
    suffix = Path(clean).suffix.lower()
    if suffix in _DISALLOWED_SOURCE_SUFFIXES or clean.lower().endswith(".env"):
        raise SourceEvidenceError(f"为保护凭据安全，拒绝上传密钥/环境文件：{clean!r}")
    if suffix and suffix not in _SOURCE_SUFFIXES:
        raise SourceEvidenceError(f"当前只支持受控文本/Markdown/OOXML/EML/SRT 素材，暂不支持 {suffix!r}")
    return clean


def validate_source_content(filename: str, content: str, *, allow_large: bool = False) -> str:
    """Validate size, encoding cleanliness, and absence of raw credentials."""
    if not isinstance(content, str):
        raise SourceEvidenceError("素材内容必须为 UTF-8 文本")
    if "\x00" in content:
        raise SourceEvidenceError(f"检测到二进制内容，暂不支持直接作为文本素材：{filename!r}")
    encoded = content.encode("utf-8")
    max_bytes = MAX_TEXT_EXTRACT_BYTES if allow_large else MAX_SOURCE_UPLOAD_BYTES
    if len(encoded) > max_bytes:
        raise SourceEvidenceError(f"{filename} 超过单文件上限（{max_bytes // 1024} KB）")
    findings = scan_text(content)
    if findings:
        kinds = ", ".join(f.kind for f in findings)
        raise SecretInPayload(f"素材 {filename} 疑似包含明文凭据（{kinds}），已拒绝入库；请脱敏后再上传。")
    return content


# ---------------------------------------------------------------------------
# C05: Zero-dependency stdlib OOXML / EML / SRT extraction & Zip-bomb / XXE guards
# ---------------------------------------------------------------------------

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_XML_XXE_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SLIDE_XML_RE = re.compile(r"^ppt/slides/slide(\d+)\.xml$", re.IGNORECASE)
_SRT_TIME_RE = re.compile(
    r"^\s*(\d{1,2}):(\d{2}):(\d{2})[,.](\d{1,3})\s*-->\s*(\d{1,2}):(\d{2}):(\d{2})[,.](\d{1,3})"
)
_DOCX_HEADING_STYLE_RE = re.compile(r"^(?:Heading|标题|Title)\s*(\d*)$", re.IGNORECASE)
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
    if name.startswith(("/", "\\")) or _WIN_DRIVE_RE.match(name):
        raise SourceEvidenceError(f"检测到 Zip Slip 绝对路径成员，已拒绝：{name!r}")
    norm = name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if any(p == ".." for p in parts):
        raise SourceEvidenceError(f"检测到 Zip Slip 路径穿越成员，已拒绝：{name!r}")
    return "/".join(parts)


def _safe_parse_xml(raw_xml: bytes, *, member: str) -> ET.Element:
    if _XML_XXE_RE.search(raw_xml):
        raise SourceEvidenceError(f"检测到 XML DOCTYPE/ENTITY 声明（XXE 防护熔断）：{member!r}")
    try:
        return ET.fromstring(raw_xml)
    except ET.ParseError as err:
        raise SourceEvidenceError(f"XML 解析失败（{member!r}）：{err}") from err


def _safe_read_ooxml_members(raw_bytes: bytes, *, filename: str = "") -> dict[str, bytes]:
    """Read an OOXML archive strictly enforcing Zip-bomb, Zip Slip, and XXE hard limits."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise SourceEvidenceError("OOXML 载荷必须为字节序列")
    archive_size = len(raw_bytes)
    if archive_size == 0:
        raise SourceEvidenceError(f"空的 OOXML 压缩包：{filename!r}")
    if archive_size > MAX_OOXML_ARCHIVE_BYTES:
        raise SourceEvidenceError(
            f"OOXML 原始压缩包超过上限（{MAX_OOXML_ARCHIVE_BYTES // (1024 * 1024)} MB）：{filename!r}"
        )
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r")
    except zipfile.BadZipFile as err:
        raise SourceEvidenceError(f"无效的 OOXML/Zip 文件：{filename!r}") from err

    members: dict[str, bytes] = {}
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_OOXML_ENTRIES:
            raise SourceEvidenceError(f"OOXML 成员条目数超过上限（{MAX_OOXML_ENTRIES}）：{len(infos)}")

        total_uncompressed = 0
        total_compressed = 0
        for info in infos:
            safe_rel = _validate_zip_member_path(info.filename, filename=filename)
            if info.is_dir():
                continue
            if info.file_size > MAX_OOXML_ENTRY_UNCOMPRESSED_BYTES:
                raise SourceEvidenceError(
                    f"OOXML 单条目解压体积超过上限（{MAX_OOXML_ENTRY_UNCOMPRESSED_BYTES // (1024 * 1024)} MB）：{safe_rel!r}"
                )
            entry_buf = bytearray()
            entry_uncompressed = 0
            comp_size = max(int(info.compress_size or 0), 1)
            total_compressed += comp_size
            try:
                with zf.open(info, "r") as stream:
                    while True:
                        chunk = stream.read(65_536)
                        if not chunk:
                            break
                        entry_uncompressed += len(chunk)
                        total_uncompressed += len(chunk)
                        if entry_uncompressed > MAX_OOXML_ENTRY_UNCOMPRESSED_BYTES:
                            raise SourceEvidenceError(
                                f"OOXML 单条目流式解压超过上限（{MAX_OOXML_ENTRY_UNCOMPRESSED_BYTES // (1024 * 1024)} MB）：{safe_rel!r}"
                            )
                        if total_uncompressed > MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES:
                            raise SourceEvidenceError(
                                f"OOXML 累计解压体积超过上限（{MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES // (1024 * 1024)} MB）：{filename!r}"
                            )
                        if (
                            entry_uncompressed > MAX_OOXML_RATIO_TRIGGER_BYTES
                            and (entry_uncompressed / comp_size) > MAX_OOXML_COMPRESSION_RATIO
                        ):
                            raise SourceEvidenceError(
                                f"检测到异常压缩比（Zip-bomb 熔断，>{MAX_OOXML_COMPRESSION_RATIO:.0f}:1）：{safe_rel!r}"
                            )
                        if (
                            total_uncompressed > MAX_OOXML_RATIO_TRIGGER_BYTES
                            and (total_uncompressed / max(total_compressed, 1)) > MAX_OOXML_COMPRESSION_RATIO
                        ):
                            raise SourceEvidenceError(
                                f"检测到整包异常压缩比（Zip-bomb 熔断，>{MAX_OOXML_COMPRESSION_RATIO:.0f}:1）：{filename!r}"
                            )
                        entry_buf.extend(chunk)
            except (zipfile.BadZipFile, RuntimeError, OSError) as err:
                raise SourceEvidenceError(f"读取 OOXML 成员失败（{safe_rel!r}）：{err}") from err

            data = bytes(entry_buf)
            low_rel = safe_rel.lower()
            if (low_rel.endswith(".xml") or low_rel.endswith(".rels")) and _XML_XXE_RE.search(data):
                raise SourceEvidenceError(f"检测到 XML DOCTYPE/ENTITY 声明（XXE 防护熔断）：{safe_rel!r}")
            members[safe_rel] = data
    return members


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def extract_docx_bytes(raw_bytes: bytes, *, filename: str = "document.docx") -> dict[str, Any]:
    """Extract normalized Markdown text and deterministic anchors from a `.docx` archive."""
    members = _safe_read_ooxml_members(raw_bytes, filename=filename)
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
    letters = "".join(ch for ch in ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def extract_xlsx_bytes(raw_bytes: bytes, *, filename: str = "workbook.xlsx") -> dict[str, Any]:
    """Extract normalized Markdown text and sheet/row anchors from an `.xlsx` archive."""
    members = _safe_read_ooxml_members(raw_bytes, filename=filename)
    wb_xml = members.get("xl/workbook.xml")
    if wb_xml is None:
        raise SourceEvidenceError(f"缺少 xl/workbook.xml，不是有效的 .xlsx 文档：{filename!r}")

    shared_strings: list[str] = []
    ss_xml = members.get("xl/sharedStrings.xml")
    if ss_xml is not None:
        ss_root = _safe_parse_xml(ss_xml, member="xl/sharedStrings.xml")
        for si in ss_root:
            if _local_tag(si.tag) != "si":
                continue
            parts = [el.text for el in si.iter() if _local_tag(el.tag) == "t" and el.text]
            shared_strings.append("".join(parts))

    rels_map: dict[str, str] = {}
    rels_xml = members.get("xl/_rels/workbook.xml.rels")
    if rels_xml is not None:
        rels_root = _safe_parse_xml(rels_xml, member="xl/_rels/workbook.xml.rels")
        for rel in rels_root:
            if _local_tag(rel.tag) != "Relationship":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "").lstrip("/")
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
            r_attr = el.attrib.get("r", "")
            row_no = int(r_attr) if r_attr.isdigit() else fallback_row_no
            row_map: dict[int, str] = {}
            next_col = 0
            for cell in el:
                if _local_tag(cell.tag) != "c":
                    continue
                ref = cell.attrib.get("r", "")
                col_idx = _col_letters_to_index(ref) if ref else next_col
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
                row_map[col_idx] = val.strip().replace("|", "\\|").replace("\n", " ")
            if row_map:
                max_c = max(row_map)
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
    return {
        "format": "xlsx",
        "text": text,
        "metadata": {
            "sheets": sheets_out,
            "row_counts": row_counts,
        },
    }


def extract_pptx_bytes(raw_bytes: bytes, *, filename: str = "deck.pptx") -> dict[str, Any]:
    """Extract normalized Markdown text and `#Slide-<n>` anchors from a `.pptx` archive."""
    members = _safe_read_ooxml_members(raw_bytes, filename=filename)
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
                    sp_paras.append(p_txt)
            if not sp_paras:
                continue
            if is_title and not title_text:
                title_text = " ".join(sp_paras)[:120]
            else:
                body_lines.extend(sp_paras)

        # Fallback if slide has text outside `sp` shapes (e.g. tables)
        if not title_text and not body_lines:
            for p in root.iter():
                if _local_tag(p.tag) == "p":
                    p_txt = "".join(t.text for t in p.iter() if _local_tag(t.tag) == "t" and t.text).strip()
                    if p_txt:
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
                        note_lines.append(nt)
            if note_lines:
                lines.append(f"Notes: {' '.join(note_lines)}")
        lines.append("")

    text = "\n".join(lines).strip()
    return {
        "format": "pptx",
        "text": text,
        "metadata": {
            "slides_count": len(slide_entries),
            "headings": headings_out,
        },
    }


def extract_eml_bytes(raw_bytes: bytes, *, filename: str = "message.eml") -> dict[str, Any]:
    """Extract normalized Markdown text (`# Header`, `# Body`, `# Part-n`) from an `.eml` email."""
    if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
        raise SourceEvidenceError(f"EML 文件超过大小上限：{filename!r}")
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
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
                plain_parts.append(content.strip())
            elif ctype == "text/html" and content.strip():
                cleaned = _strip_html_for_eml(content)
                if cleaned:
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
                html_parts.append(cleaned)
        elif content.strip():
            plain_parts.append(content.strip())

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


def extract_srt_bytes(raw_bytes: bytes, *, filename: str = "subtitles.srt") -> dict[str, Any]:
    """Extract normalized Markdown text with `#HH:MM:SS` anchors from an `.srt` subtitle file."""
    if len(raw_bytes) > MAX_TEXT_EXTRACT_BYTES:
        raise SourceEvidenceError(f"SRT 文件超过大小上限：{filename!r}")
    if b"\x00" in raw_bytes:
        raise SourceEvidenceError(f"SRT 文件包含非法二进制字节：{filename!r}")
    raw_text = raw_bytes.decode("utf-8-sig", errors="replace")
    raw_lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    cues: list[tuple[str, float, str]] = []  # (hhmmss, end_sec, text)
    i = 0
    n = len(raw_lines)
    while i < n:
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
) -> dict[str, Any]:
    """Extract canonical UTF-8 text, format metadata, and hashes for any supported source format."""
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

    if suffix == ".docx":
        extracted = extract_docx_bytes(raw_bytes, filename=fname)
    elif suffix == ".xlsx":
        extracted = extract_xlsx_bytes(raw_bytes, filename=fname)
    elif suffix == ".pptx":
        extracted = extract_pptx_bytes(raw_bytes, filename=fname)
    elif suffix == ".eml":
        extracted = extract_eml_bytes(raw_bytes, filename=fname)
    elif suffix == ".srt":
        extracted = extract_srt_bytes(raw_bytes, filename=fname)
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

    manifest_chunks: list[dict[str, Any]] = []
    for c_idx, (anchor, l_start, l_end, c_text) in enumerate(raw_chunks):
        c_bytes = c_text.encode("utf-8")
        ref = blob_store.put_bytes(c_bytes, media_type="text/plain; charset=utf-8")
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
    manifest_ref = blob_store.put_json(manifest_payload)
    manifest_payload["manifest_blob_sha256"] = manifest_ref.sha256
    return manifest_payload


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
) -> dict[str, Any]:
    """List and index authorized read-only source documents with hashes, headings & Obsidian info."""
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
    # Phase 1: Collect lightweight metadata only (enforcing ALWAYS_DENIED_PATHS) before reading content,
    # so large Obsidian vaults never read/hash thousands of files just to display `cap` items.
    raw_candidates: list[tuple[int, float, str, Path, int, bool, bool, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS and not d.startswith("."))
        cur = Path(dirpath)
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            candidate = cur / fname
            try:
                if candidate.is_symlink():
                    continue
                resolved = candidate.resolve()
                if not resolved.is_relative_to(root) or not resolved.is_file():
                    continue
                rel = normalize_path(resolved.relative_to(root).as_posix())
                if not rel or matches_any(ALWAYS_DENIED_PATHS, rel):
                    continue
                suffix = resolved.suffix.lower()
                if suffix not in _SOURCE_SUFFIXES:
                    continue
                is_draft = rel.startswith("drafts/") or rel.startswith("reports/")
                if is_draft and not include_drafts:
                    continue
                st = resolved.stat()
                max_sz = MAX_OOXML_ARCHIVE_BYTES if suffix in _OOXML_SUFFIXES else MAX_TEXT_EXTRACT_BYTES
                if st.st_size > max_sz:
                    continue
            except OSError:
                continue
            in_sources_dir = rel.startswith("sources/")
            priority = 0 if in_sources_dir else 1
            raw_candidates.append((priority, -st.st_mtime, rel, resolved, int(st.st_size), is_draft, in_sources_dir, fname))

    raw_candidates.sort(key=lambda row: (row[0], row[1], row[2]))
    truncated = len(raw_candidates) > cap
    entries: list[dict[str, Any]] = []
    for _prio, neg_mtime, rel, resolved, size_bytes, is_draft, in_sources_dir, fname in raw_candidates[:cap]:
        try:
            suffix = resolved.suffix.lower()
            if suffix in _RICH_SOURCE_SUFFIXES:
                doc = extract_source_document(resolved, filename=fname, scan_secrets=False)
                text = doc["text"]
                full_sha = doc["sha256"]
                parsed = doc["parsed"]
                doc_format = doc["format"]
                doc_meta = doc["metadata"]
            else:
                raw = resolved.read_bytes()
                if b"\x00" in raw:
                    continue
                text = raw.decode("utf-8", errors="replace")
                full_sha = sha256_text(text)
                parsed = parse_markdown_document(text)
                doc_format = suffix.lstrip(".") or "txt"
                doc_meta = {}
        except (OSError, SourceEvidenceError, SecretInPayload):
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


def extract_source_snippet(
    workspace_root: Path,
    rel_path: str,
    *,
    heading: str = "",
    expected_hash: str = "",
    max_chars: int = 6000,
    historical_text: str = "",
    blob_store: Any = None,
) -> dict[str, Any]:
    """Resolve a cited source path + optional heading using the exact platform read boundary."""
    root = workspace_root.resolve()
    clean = str(rel_path or "").strip().replace("\\", "/")
    if not clean or "\x00" in clean or clean.startswith("/") or clean.startswith("~"):
        raise BoundaryViolation(f"invalid source path: {rel_path!r}")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise BoundaryViolation(f"source path traversal refused: {rel_path!r}")
    norm_input = normalize_path(clean)
    if not norm_input or matches_any(ALWAYS_DENIED_PATHS, norm_input):
        raise BoundaryViolation(f"source path denied by platform policy: {norm_input or clean}")

    candidate = root.joinpath(*parts)
    # Allow shorthand filename lookup inside sources/ when model cited `meeting.md` directly.
    if not candidate.exists() and len(parts) == 1:
        alt = root / "sources" / parts[0]
        if alt.is_file() and not alt.is_symlink():
            candidate = alt

    if candidate.is_symlink():
        raise BoundaryViolation(f"symlink source refused: {rel_path!r}")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise BoundaryViolation(f"source path escapes workspace: {rel_path!r}")
    norm_rel = normalize_path(resolved.relative_to(root).as_posix())
    if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel):
        raise BoundaryViolation(f"resolved source path denied by platform policy: {norm_rel}")
    if not resolved.is_file():
        raise FileNotFoundError(f"source file not found: {clean!r}")

    suffix = resolved.suffix.lower()
    file_size = resolved.stat().st_size
    max_preview_bytes = MAX_SOURCE_UPLOAD_BYTES * 2

    # Fast path: if an indexed chunk manifest exists in SourceIndex and blob_store is available,
    # retrieve the exact chunk for >512KB files without loading the whole file.
    chunk_manifest: dict[str, Any] | None = None
    if blob_store is not None and file_size > CHUNK_THRESHOLD_BYTES:
        with suppress(Exception):
            idx_obj = SourceIndex(root, blob_store=blob_store)
            try:
                rec = idx_obj.get_file_record(norm_rel)
                if rec and rec.get("chunk_manifest"):
                    chunk_manifest = rec["chunk_manifest"]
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

    if suffix in _RICH_SOURCE_SUFFIXES:
        doc = extract_source_document(resolved, filename=resolved.name, scan_secrets=False)
        text = doc["text"]
        full_sha = doc["sha256"]
    else:
        if file_size > max_preview_bytes and blob_store is None:
            raise SourceEvidenceError(f"source file exceeds preview limit ({max_preview_bytes // 1024} KB): {clean!r}")
        if file_size > MAX_TEXT_EXTRACT_BYTES:
            raise SourceEvidenceError(f"source file exceeds extract limit ({MAX_TEXT_EXTRACT_BYTES // (1024 * 1024)} MB): {clean!r}")
        raw = resolved.read_bytes()
        if b"\x00" in raw:
            raise SourceEvidenceError(f"binary file cannot be previewed as source snippet: {clean!r}")
        text = raw.decode("utf-8", errors="replace")
        full_sha = sha256_text(text)

    if blob_store is not None and len(text.encode("utf-8")) > CHUNK_THRESHOLD_BYTES:
        with suppress(Exception):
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
) -> dict[str, Any]:
    """Deterministically inspect citation validity (version + heading), tables, prose & gaps.

    Honesty invariants:
    - Stale-hash citations and missing-heading citations NEVER count toward valid coverage.
    - Markdown table data rows and fact-section prose are audited in addition to bullets.
    - When `total_checked == 0`, returns `coverage_ratio=None` (`evaluated=False`) rather than 100%.
    - Separates machine-verifiable checks (`version_verified`, `heading_verified`) from
      human fact sign-off (`human_verified=False`).
    """
    root = workspace_root.resolve()
    lines = draft_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    citations: list[dict[str, Any]] = []
    broken_citations: list[dict[str, Any]] = []
    stale_citations: list[dict[str, Any]] = []
    missing_heading_citations: list[dict[str, Any]] = []
    uncited_claims: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    unresolved_items: list[dict[str, Any]] = []

    file_meta_cache: dict[str, tuple[str, list[str]] | None] = (
        dict(preindexed_sources) if preindexed_sources is not None else {}
    )

    def _resolve_file_meta(path_str: str) -> tuple[str, list[str]] | None:
        clean_key = normalize_path(path_str)
        if path_str in file_meta_cache:
            return file_meta_cache[path_str]
        if clean_key and clean_key in file_meta_cache:
            return file_meta_cache[clean_key]
        if clean_key and "/" not in clean_key and f"sources/{clean_key}" in file_meta_cache:
            return file_meta_cache[f"sources/{clean_key}"]
        try:
            parts = [p for p in str(path_str or "").strip().replace("\\", "/").split("/") if p]
            if not parts or any(p in {".", ".."} for p in parts) or not clean_key or matches_any(ALWAYS_DENIED_PATHS, clean_key):
                file_meta_cache[path_str] = None
                return None
            candidate = root.joinpath(*parts)
            if not candidate.exists() and len(parts) == 1:
                alt = root / "sources" / parts[0]
                if alt.is_file() and not alt.is_symlink():
                    candidate = alt
            if candidate.is_symlink():
                file_meta_cache[path_str] = None
                return None
            resolved = candidate.resolve()
            if not resolved.is_relative_to(root) or not resolved.is_file():
                file_meta_cache[path_str] = None
                return None
            norm_rel = normalize_path(resolved.relative_to(root).as_posix())
            if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel):
                file_meta_cache[path_str] = None
                return None
            if norm_rel in file_meta_cache:
                file_meta_cache[path_str] = file_meta_cache[norm_rel]
                return file_meta_cache[norm_rel]
            if resolved.suffix.lower() in _RICH_SOURCE_SUFFIXES:
                doc = extract_source_document(resolved, filename=resolved.name, scan_secrets=False)
                full_text = doc["text"]
                parsed_doc = doc["parsed"]
            else:
                full_text = read_utf8_exact(resolved)
                parsed_doc = parse_markdown_document(full_text)
            headings = [str(h["text"]).strip().lower() for h in parsed_doc["headings"]]
            meta = (sha256_text(full_text), headings)
            file_meta_cache[path_str] = meta
            file_meta_cache[norm_rel] = meta
        except Exception:  # noqa: BLE001
            file_meta_cache[path_str] = None
        return file_meta_cache[path_str]

    def _heading_matches(target: str, headings_lower: list[str]) -> bool:
        clean_t = target.strip().lstrip("#").strip().lower()
        if not clean_t:
            return True
        if any(h == clean_t or clean_t in h for h in headings_lower):
            return True
        # Structured C05 anchor matching (e.g. `Sheet1!R1-R10` matches `sheet1`, `P1` matches paragraphs)
        xlsx_m = _XLSX_RANGE_ANCHOR_RE.match(clean_t)
        if xlsx_m:
            sheet_key = xlsx_m.group(1).strip().lower()
            if any(h == sheet_key for h in headings_lower):
                return True
        return bool(_P_ANCHOR_RE.match(clean_t) and headings_lower)

    fence_state: tuple[str, int] | None = None
    in_table_body = False
    heading_stack: list[tuple[int, str]] = []
    current_heading = ""
    cited_claim_count = 0
    version_verified_count = 0
    heading_verified_count = 0

    for idx, line in enumerate(lines):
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

        if _TABLE_SEP_RE.match(stripped) and "|" in stripped:
            in_table_body = True
            continue

        is_table_row = in_table_body and stripped.startswith("|") and stripped.count("|") >= 2
        if not stripped.startswith("|"):
            in_table_body = False

        line_cites = list(_CITE_RE.finditer(line))
        line_valid_cites = 0
        for m in line_cites:
            parsed = parse_citation_spec(m.group(1))
            rec = {"line": line_no, "raw": m.group(0), **parsed}
            citations.append(rec)
            meta = _resolve_file_meta(parsed["path"])
            if meta is None:
                broken_citations.append(rec)
                continue
            actual_sha, headings_lower = meta
            is_stale = bool(parsed["short_hash"] and not actual_sha.startswith(parsed["short_hash"]))
            heading_ok = _heading_matches(parsed["heading"], headings_lower)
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

        if "冲突" in stripped:
            conflicts.append({"line": line_no, "heading": current_heading, "text": stripped[:220]})

        task_match = _TASK_RE.match(line)
        has_unresolved_marker = bool(_UNRESOLVED_MARKER_RE.search(stripped))
        if has_unresolved_marker:
            unresolved_items.append({"line": line_no, "heading": current_heading, "text": stripped[:220]})
        elif task_match and task_match.group(1) == " ":
            has_complete_owner_due = bool(_HAS_OWNER_RE.search(stripped) and _HAS_DUE_RE.search(stripped))
            if not has_complete_owner_due:
                unresolved_items.append({"line": line_no, "heading": current_heading, "text": stripped[:220]})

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
        elif is_fact_section and not stripped.startswith((">", "|", "#")) and len(stripped) >= 24:
            if line_valid_cites > 0:
                cited_claim_count += 1
            else:
                uncited_claims.append({"line": line_no, "heading": current_heading, "text": stripped[:200]})

    total_checked = cited_claim_count + len(uncited_claims)
    evaluated = total_checked > 0
    return {
        "draft_path": draft_rel_path,
        "citations_count": len(citations),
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
        self.workspace_root = Path(workspace_root).resolve()
        self.db_path = (
            Path(db_path).resolve()
            if db_path is not None
            else (self.workspace_root / ".service" / "source_index.db")
        )
        self.blob_store = blob_store
        self._force_fallback = bool(force_fallback)
        self.index_engine: str = "fallback_scan"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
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
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS and not d.startswith("."))
                cur = Path(dirpath)
                for fname in sorted(filenames):
                    if fname.startswith("."):
                        continue
                    candidate = cur / fname
                    try:
                        if candidate.is_symlink():
                            continue
                        resolved = candidate.resolve()
                        if not resolved.is_relative_to(root) or not resolved.is_file():
                            continue
                        rel = normalize_path(resolved.relative_to(root).as_posix())
                        if not rel or matches_any(ALWAYS_DENIED_PATHS, rel):
                            continue
                        suffix = resolved.suffix.lower()
                        if suffix not in _SOURCE_SUFFIXES:
                            continue
                        is_draft = rel.startswith("drafts/") or rel.startswith("reports/")
                        if is_draft and not include_drafts:
                            continue
                        st = resolved.stat()
                    except OSError:
                        continue

                    scanned += 1
                    seen_paths.add(rel)
                    sig = (int(st.st_mtime_ns), int(st.st_size))
                    if existing.get(rel) == sig:
                        skipped += 1
                        continue

                    try:
                        doc = extract_source_document(resolved, filename=fname, scan_secrets=True)
                    except (SourceEvidenceError, SecretInPayload, OSError) as err:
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
_EXPORT_DATE_RE = re.compile(r"\b(20\d{2})[-/](\d{1,2})[-/](\d{1,2})\b")


def _xml_escape(text: str) -> str:
    # Strip invalid XML 1.0 control characters before escaping.
    cleaned = "".join(ch for ch in str(text) if ch in "\t\n\r" or ord(ch) >= 0x20)
    return (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _strip_citations_from_markdown(text: str) -> str:
    lines = text.replace("\r\n", "\n").split("\n")
    cleaned: list[str] = []
    for ln in lines:
        stripped = _CITE_RE.sub("", ln)
        stripped = re.sub(r"[ \t]{2,}", " ", stripped).rstrip()
        cleaned.append(stripped)
    return "\n".join(cleaned)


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
    workspace_root: Path,
    *,
    draft_text_for_bundle: str,
    raw_draft_text: str,
    truth_seal: dict[str, Any],
) -> bytes:
    """Build a self-verifying `.zip` evidence bundle containing draft, cited sources, truth_seal.json & manifest.sha256."""
    from daedalus.security.outbound import assert_outbound_clean

    root = workspace_root.resolve()
    bundle_files: dict[str, bytes] = {}
    bundle_files["draft.md"] = draft_text_for_bundle.encode("utf-8")

    # Collect ONLY actually cited, authorized, non-sensitive workspace sources.
    cited_paths: list[str] = []
    for m in _CITE_RE.finditer(raw_draft_text):
        parsed = parse_citation_spec(m.group(1))
        p_str = parsed.get("path", "").strip()
        if p_str and p_str not in cited_paths:
            cited_paths.append(p_str)

    for rel_cand in cited_paths:
        clean = rel_cand.replace("\\", "/").strip()
        if not clean or clean.startswith(("/", "~")) or "\x00" in clean:
            continue
        parts = [p for p in clean.split("/") if p]
        if not parts or any(p in {".", ".."} for p in parts):
            continue
        cand = root.joinpath(*parts)
        if not cand.exists() and len(parts) == 1:
            alt = root / "sources" / parts[0]
            if alt.is_file() and not alt.is_symlink():
                cand = alt
        if cand.is_symlink():
            continue
        resolved = cand.resolve()
        if not resolved.is_relative_to(root) or not resolved.is_file():
            continue
        norm_rel = normalize_path(resolved.relative_to(root).as_posix())
        if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel):
            continue
        raw_src = resolved.read_bytes()
        # Verify referenced source contains zero plaintext credentials before packaging!
        if resolved.suffix.lower() in _RICH_SOURCE_SUFFIXES:
            doc = extract_source_document(resolved, filename=resolved.name, scan_secrets=True)
            assert_outbound_clean(doc["text"], where=f"export_zip_source:{norm_rel}")
        else:
            assert_outbound_clean(raw_src.decode("utf-8", errors="replace"), where=f"export_zip_source:{norm_rel}")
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
) -> tuple[bytes, str, str]:
    """Export a workspace draft into `html|md|docx|xlsx|ics|zip` with strict boundary & secret gates."""
    from daedalus.security.outbound import assert_outbound_clean

    clean_fmt = str(fmt or "").strip().lower()
    if clean_fmt not in SUPPORTED_EXPORT_FORMATS:
        raise SourceEvidenceError(f"不支持的导出格式：{fmt!r}（支持：{', '.join(sorted(SUPPORTED_EXPORT_FORMATS))}）")

    root = workspace_root.resolve()
    clean = str(rel_path or "").strip().replace("\\", "/")
    if not clean or "\x00" in clean or clean.startswith(("/", "~")):
        raise BoundaryViolation(f"invalid export path: {rel_path!r}")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise BoundaryViolation(f"export path traversal refused: {rel_path!r}")
    norm_in = normalize_path(clean)
    if not norm_in or matches_any(ALWAYS_DENIED_PATHS, norm_in):
        raise BoundaryViolation(f"export path denied by platform policy: {norm_in or clean}")

    candidate = root.joinpath(*parts)
    if candidate.is_symlink():
        raise BoundaryViolation(f"symlink export refused: {rel_path!r}")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise BoundaryViolation(f"export path escapes workspace: {rel_path!r}")
    norm_rel = normalize_path(resolved.relative_to(root).as_posix())
    if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel):
        raise BoundaryViolation(f"resolved export path denied by platform policy: {norm_rel}")
    if not resolved.is_file():
        raise FileNotFoundError(f"draft file not found: {norm_rel!r}")

    raw_text = read_utf8_exact(resolved)
    # Hard anti-leak gate BEFORE generating any export artifact.
    assert_outbound_clean(raw_text, where=f"export:{norm_rel}")

    export_text = _strip_citations_from_markdown(raw_text) if strip_citations else raw_text
    assert_outbound_clean(export_text, where=f"export_rendered:{norm_rel}")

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
    # clean_fmt == "zip"
    payload = _render_export_zip_bundle(
        root,
        draft_text_for_bundle=export_text,
        raw_draft_text=raw_text,
        truth_seal=seal,
    )
    return payload, "application/zip", f"{safe_stem}_evidence_bundle.zip"
