"""Source provenance, Obsidian URI resolution, and draft evidence auditing for Dae-Wings.

Separates dated, cited project facts (`sources/` & authorized read-only Markdown notes)
from mutable drafts (`drafts/`) and revocable user style preferences (`PersonalMemoryStore`).
All operations are strictly local, deterministic, zero-dependency, and symlink/traversal safe.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from daedalus.errors import BoundaryViolation, DaedalusError
from daedalus.infrastructure.redact import redact_text
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any, normalize_path
from daedalus.security.outbound import SecretInPayload, scan_text

MAX_SOURCE_UPLOAD_BYTES = 512_000
MAX_SOURCES_PER_BATCH = 20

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
    }
)
_SOURCE_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".csv", ".tsv", ".json", ".yaml", ".yml", ".log", ".rst"})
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
        raise SourceEvidenceError(f"当前只支持纯文本/Markdown/CSV/JSON/YAML 素材，暂不支持 {suffix!r}")
    return clean


def validate_source_content(filename: str, content: str) -> str:
    """Validate size, encoding cleanliness, and absence of raw credentials."""
    if not isinstance(content, str):
        raise SourceEvidenceError("素材内容必须为 UTF-8 文本")
    if "\x00" in content:
        raise SourceEvidenceError(f"检测到二进制内容，暂不支持直接作为文本素材：{filename!r}")
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_SOURCE_UPLOAD_BYTES:
        raise SourceEvidenceError(f"{filename} 超过单文件上限（{MAX_SOURCE_UPLOAD_BYTES // 1024} KB）")
    findings = scan_text(content)
    if findings:
        kinds = ", ".join(f.kind for f in findings)
        raise SecretInPayload(f"素材 {filename} 疑似包含明文凭据（{kinds}），已拒绝入库；请脱敏后再上传。")
    return content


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
                if st.st_size > MAX_SOURCE_UPLOAD_BYTES:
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
            raw = resolved.read_bytes()
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        full_sha = sha256_text(text)
        parsed = parse_markdown_document(text)
        entries.append(
            {
                "path": rel,
                "name": fname,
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
    max_preview_bytes = MAX_SOURCE_UPLOAD_BYTES * 2
    if resolved.stat().st_size > max_preview_bytes:
        raise SourceEvidenceError(f"source file exceeds preview limit ({max_preview_bytes // 1024} KB): {clean!r}")

    raw = resolved.read_bytes()
    if b"\x00" in raw:
        raise SourceEvidenceError(f"binary file cannot be previewed as source snippet: {clean!r}")
    text = raw.decode("utf-8", errors="replace")
    full_sha = sha256_text(text)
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
        return any(h == clean_t or clean_t in h for h in headings_lower)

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
