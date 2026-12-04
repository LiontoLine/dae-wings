# ruff: noqa: RUF001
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
_SOURCE_SUFFIXES = frozenset(
    {".md", ".markdown", ".txt", ".csv", ".tsv", ".json", ".yaml", ".yml", ".log", ".rst"}
)
_DISALLOWED_SOURCE_SUFFIXES = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".env"}
)

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_TAG_RE = re.compile(r"(?:^|[\s,(（])#([A-Za-z0-9_\-\u4e00-\u9fff/]{1,40})")
_TASK_RE = re.compile(r"^\s*[-*+]\s+\[([ xX])\]\s+(.+?)\s*$")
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
        raise SourceEvidenceError(
            f"当前只支持纯文本/Markdown/CSV/JSON/YAML 素材，暂不支持 {suffix!r}"
        )
    return clean


def validate_source_content(filename: str, content: str) -> str:
    """Validate size, encoding cleanliness, and absence of raw credentials."""
    if not isinstance(content, str):
        raise SourceEvidenceError("素材内容必须为 UTF-8 文本")
    if "\x00" in content:
        raise SourceEvidenceError(f"检测到二进制内容，暂不支持直接作为文本素材：{filename!r}")
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_SOURCE_UPLOAD_BYTES:
        raise SourceEvidenceError(
            f"{filename} 超过单文件上限（{MAX_SOURCE_UPLOAD_BYTES // 1024} KB）"
        )
    findings = scan_text(content)
    if findings:
        kinds = ", ".join(f.kind for f in findings)
        raise SecretInPayload(
            f"素材 {filename} 疑似包含明文凭据（{kinds}），已拒绝入库；请脱敏后再上传。"
        )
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
    in_fence = False
    current_heading = ""

    for zero_idx in range(start_idx, len(lines)):
        line_no = zero_idx + 1
        line = lines[zero_idx]
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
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
    items: list[tuple[int, float, dict[str, Any]]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _IGNORED_DIRS and not d.startswith(".")
        )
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
                rel = resolved.relative_to(root).as_posix()
                suffix = resolved.suffix.lower()
                if suffix not in _SOURCE_SUFFIXES:
                    continue
                is_draft = rel.startswith("drafts/") or rel.startswith("reports/")
                if is_draft and not include_drafts:
                    continue
                st = resolved.stat()
                if st.st_size > MAX_SOURCE_UPLOAD_BYTES:
                    continue
                raw = resolved.read_bytes()
                if b"\x00" in raw:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue

            full_sha = sha256_text(text)
            parsed = parse_markdown_document(text)
            in_sources_dir = rel.startswith("sources/")
            entry = {
                "path": rel,
                "name": fname,
                "role": "draft" if is_draft else ("uploaded_source" if in_sources_dir else "workspace_note"),
                "readonly_protected": in_sources_dir,
                "size_bytes": int(st.st_size),
                "sha256": full_sha,
                "short_hash": short_hash(full_sha),
                "modified_at": datetime.fromtimestamp(st.st_mtime, tz=UTC).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "headings": parsed["headings"][:20],
                "tags": parsed["tags"][:15],
                "open_tasks_count": len(parsed["open_tasks"]),
                "obsidian_uri": build_obsidian_uri(root, rel),
            }
            # Sort uploaded sources first, then newest modified first.
            priority = 0 if in_sources_dir else 1
            items.append((priority, -st.st_mtime, entry))

    items.sort(key=lambda row: (row[0], row[1], row[2]["path"]))
    return {
        "workspace_root": str(root),
        "obsidian_vault": vault_info[1] if vault_info else "",
        "sources": [row[2] for row in items[:cap]],
        "truncated": len(items) > cap,
    }


def extract_source_snippet(
    workspace_root: Path,
    rel_path: str,
    *,
    heading: str = "",
    expected_hash: str = "",
    max_chars: int = 6000,
) -> dict[str, Any]:
    """Resolve a cited source path + optional heading into verified snippet lines and URI."""
    root = workspace_root.resolve()
    clean = str(rel_path or "").strip().replace("\\", "/")
    if not clean or "\x00" in clean or clean.startswith("/") or clean.startswith("~"):
        raise BoundaryViolation(f"invalid source path: {rel_path!r}")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise BoundaryViolation(f"source path traversal refused: {rel_path!r}")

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
    if not resolved.is_file():
        raise FileNotFoundError(f"source file not found: {clean!r}")

    raw = resolved.read_bytes()
    if b"\x00" in raw:
        raise SourceEvidenceError(f"binary file cannot be previewed as source snippet: {clean!r}")
    text = raw.decode("utf-8", errors="replace")
    full_sha = sha256_text(text)
    cur_short = short_hash(full_sha)
    norm_rel = resolved.relative_to(root).as_posix()
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    parsed = parse_markdown_document(text)

    matched_heading = ""
    line_start = 1
    line_end = min(len(lines), 80)

    target_heading = heading.strip().lstrip("#").strip()
    if target_heading:
        lower_target = target_heading.lower()
        found = next(
            (h for h in parsed["headings"] if h["text"].strip().lower() == lower_target),
            None,
        )
        if found is None:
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

    clean_expected = expected_hash.strip().lstrip("@").lower()
    version_changed = bool(clean_expected and not full_sha.lower().startswith(clean_expected))

    return {
        "path": norm_rel,
        "heading": matched_heading or target_heading,
        "heading_found": bool(matched_heading) if target_heading else True,
        "line_start": line_start,
        "line_end": line_end,
        "sha256": full_sha,
        "short_hash": cur_short,
        "expected_hash": clean_expected,
        "version_changed": version_changed,
        "truncated": truncated,
        "snippet": redact_text(snippet_raw),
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


def audit_draft_evidence(
    workspace_root: Path,
    draft_rel_path: str,
    draft_text: str,
) -> dict[str, Any]:
    """Deterministically inspect citation coverage, version drift, conflicts, and evidence gaps."""
    root = workspace_root.resolve()
    lines = draft_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    citations: list[dict[str, Any]] = []
    broken_citations: list[dict[str, Any]] = []
    stale_citations: list[dict[str, Any]] = []
    uncited_claims: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    unresolved_items: list[dict[str, Any]] = []

    hash_cache: dict[str, str | None] = {}

    def _resolve_file_sha(path_str: str) -> str | None:
        if path_str in hash_cache:
            return hash_cache[path_str]
        try:
            info = extract_source_snippet(root, path_str, max_chars=64)
            hash_cache[path_str] = str(info["sha256"])
        except Exception:  # noqa: BLE001
            hash_cache[path_str] = None
        return hash_cache[path_str]

    in_fence = False
    current_heading = ""
    cited_claim_count = 0

    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not stripped:
            continue

        h_match = _HEADING_RE.match(line)
        if h_match:
            current_heading = h_match.group(2).strip()
            continue

        line_cites = list(_CITE_RE.finditer(line))
        line_valid_cites = 0
        for m in line_cites:
            parsed = parse_citation_spec(m.group(1))
            rec = {"line": line_no, "raw": m.group(0), **parsed}
            citations.append(rec)
            actual_sha = _resolve_file_sha(parsed["path"])
            if actual_sha is None:
                broken_citations.append(rec)
            else:
                line_valid_cites += 1
                if parsed["short_hash"] and not actual_sha.startswith(parsed["short_hash"]):
                    stale_citations.append({**rec, "current_hash": short_hash(actual_sha)})

        if "冲突" in stripped:
            conflicts.append({"line": line_no, "heading": current_heading, "text": stripped[:220]})

        task_match = _TASK_RE.match(line)
        if (task_match and task_match.group(1) == " ") or "未明确" in stripped:
            unresolved_items.append(
                {"line": line_no, "heading": current_heading, "text": stripped[:220]}
            )

        bullet_match = _BULLET_RE.match(line)
        if bullet_match:
            claim_text = bullet_match.group(1).strip()
            heading_lower = current_heading.lower()
            is_fact_section = any(h in heading_lower for h in _FACT_HEADING_HINTS)
            if line_valid_cites > 0:
                cited_claim_count += 1
            elif not line_cites and is_fact_section and len(claim_text) >= 6:
                uncited_claims.append(
                    {
                        "line": line_no,
                        "heading": current_heading,
                        "text": claim_text[:200],
                    }
                )

    total_checked = cited_claim_count + len(uncited_claims)
    return {
        "draft_path": draft_rel_path,
        "citations_count": len(citations),
        "cited_claims": cited_claim_count,
        "uncited_claims_count": len(uncited_claims),
        "uncited_claims": uncited_claims[:10],
        "broken_citations": broken_citations[:10],
        "stale_citations": stale_citations[:10],
        "conflicts": conflicts[:10],
        "unresolved_items": unresolved_items[:10],
        "coverage_ratio": round(cited_claim_count / total_checked, 2) if total_checked else 1.0,
    }
