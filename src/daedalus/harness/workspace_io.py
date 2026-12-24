"""High-cohesion workspace I/O, read-only source ingestion, and authorized blob/share helpers."""

from __future__ import annotations

import os
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from daedalus.errors import BoundaryViolation, DaedalusError
from daedalus.harness.evidence import (
    _DISALLOWED_SOURCE_SUFFIXES,
    _RICH_SOURCE_SUFFIXES,
    CHUNK_THRESHOLD_BYTES,
    MAX_SOURCE_UPLOAD_BYTES,
    MAX_SOURCES_PER_BATCH,
    SourceEvidenceError,
    build_obsidian_uri,
    extract_source_snippet,
    find_obsidian_vault,
    is_source_tainted,
    mark_source_tainted,
    parse_markdown_document,
    read_utf8_exact,
    sanitize_source_filename,
    sha256_text,
    short_hash,
    validate_source_content,
)
from daedalus.harness.evidence import (
    index_workspace_sources as index_workspace_sources,
)
from daedalus.harness.proactive_actions import ProactiveActionError
from daedalus.harness.workspace import SourceBatch
from daedalus.infrastructure.redact import redact_text
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any, normalize_path
from daedalus.security.outbound import SecretInPayload, assert_outbound_clean

_IGNORED_WORKSPACE_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", ".mypy_cache"})
_PREVIEWABLE_SUFFIXES = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".csv",
        ".tsv",
        ".py",
        ".js",
        ".ts",
        ".html",
        ".css",
        ".sql",
        ".log",
        ".rst",
        ".xml",
        ".sh",
        ".ini",
        ".cfg",
    }
)


class DotsRuntimeError(DaedalusError):
    code = "dots_runtime_error"


class DotsMissionNotFound(DotsRuntimeError):
    code = "dots_mission_not_found"


class DotsApprovalNotFound(DotsRuntimeError):
    code = "dots_approval_not_found"


class DotsFileNotFound(DotsRuntimeError):
    code = "dots_file_not_found"


def mission_workspace_dir(runtime: Any, mission_id: str) -> Path:
    mission = runtime.missions.get_mission(mission_id)
    if mission is None:
        raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
    if mission.workspace_root:
        return Path(mission.workspace_root).expanduser().resolve()
    return (runtime._missions_ws_root / mission.mission_id).resolve()


def _resolve_safe_rel_path(
    root: Path,
    rel_path: str,
    *,
    require_prefix: str = "",
    allow_internal_symlinks: bool = False,
    exc_cls: type[Exception] = DotsRuntimeError,
) -> tuple[str, Path]:
    clean = str(rel_path or "").strip().replace("\\", "/")
    if require_prefix:
        clean = clean.lstrip("./")
    if not clean or "\x00" in clean or clean.startswith("/"):
        raise exc_cls(f"invalid workspace file path: {rel_path!r}")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise exc_cls(f"workspace path traversal refused: {rel_path!r}")
    if require_prefix and (len(parts) < 2 or parts[0] != require_prefix):
        raise exc_cls(f"收藏素材不在受保护 {require_prefix}/ 目录内：{rel_path!r}")
    strict_symlink = bool(require_prefix) or not allow_internal_symlinks or parts[0] == "sources"
    cur = root
    for idx, part in enumerate(parts):
        cur = cur / part
        is_leaf = idx == len(parts) - 1
        if (strict_symlink or is_leaf) and cur.is_symlink():
            raise exc_cls(f"拒绝通过符号链接读取/挂载（symlink read refused）：{rel_path!r}")
    resolved = cur.resolve()
    root_resolved = root.resolve()
    anchor = (root_resolved / require_prefix).resolve() if require_prefix else root_resolved
    if not resolved.is_relative_to(anchor):
        raise exc_cls(f"workspace path escape refused: {rel_path!r}")
    rel_posix = resolved.relative_to(root_resolved).as_posix()
    logical_posix = "/".join(parts)
    if matches_any(ALWAYS_DENIED_PATHS, normalize_path(rel_posix)) or matches_any(ALWAYS_DENIED_PATHS, normalize_path(logical_posix)):
        raise exc_cls(f"workspace path denied by security policy: {rel_posix!r}")
    return rel_posix, resolved


def list_workspace_files(runtime: Any, mission_id: str, *, max_files: int = 120) -> dict[str, Any]:
    root = mission_workspace_dir(runtime, mission_id)
    if not root.is_dir():
        return {"mission_id": mission_id, "workspace_root": str(root), "files": []}
    cap = max(1, min(int(max_files), 500))
    root_resolved = root.resolve()
    try:
        root_stat = root_resolved.stat()
    except OSError:
        return {"mission_id": mission_id, "workspace_root": str(root), "files": []}

    entries: list[tuple[float, dict[str, Any]]] = []
    stack: list[tuple[Path, tuple[str, ...], frozenset[tuple[int, int]]]] = [
        (root_resolved, (), frozenset({(root_stat.st_dev, root_stat.st_ino)}))
    ]
    while stack:
        cur_dir, rel_parts, ancestors = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                children = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        dirs_to_push: list[tuple[Path, tuple[str, ...], frozenset[tuple[int, int]]]] = []
        for child in children:
            name = child.name
            if name.startswith("."):
                continue
            child_parts = (*rel_parts, name)
            logical_rel = "/".join(child_parts)
            if matches_any(ALWAYS_DENIED_PATHS, normalize_path(logical_rel)):
                continue
            try:
                is_link = child.is_symlink()
                if child.is_dir(follow_symlinks=True):
                    if name in _IGNORED_WORKSPACE_DIRS:
                        continue
                    if is_link and child_parts[0] == "sources":
                        continue
                    target = Path(child.path).resolve()
                    if not target.is_relative_to(root_resolved):
                        continue
                    resolved_dir_rel = target.relative_to(root_resolved).as_posix()
                    if resolved_dir_rel != "." and matches_any(ALWAYS_DENIED_PATHS, normalize_path(resolved_dir_rel)):
                        continue
                    dst = target.stat()
                    dir_key = (dst.st_dev, dst.st_ino)
                    if dir_key in ancestors:
                        continue
                    dirs_to_push.append((target, child_parts, ancestors | {dir_key}))
                    continue
                if is_link or not child.is_file(follow_symlinks=False):
                    continue
                resolved = Path(child.path).resolve()
                if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
                    continue
                resolved_rel = resolved.relative_to(root_resolved).as_posix()
                if matches_any(ALWAYS_DENIED_PATHS, normalize_path(resolved_rel)):
                    continue
                st = resolved.stat()
            except OSError:
                continue
            suffix = resolved.suffix.lower()
            entries.append(
                (
                    st.st_mtime,
                    {
                        "path": logical_rel,
                        "name": name,
                        "size_bytes": int(st.st_size),
                        "modified_at": datetime.fromtimestamp(st.st_mtime, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "is_markdown": suffix in {".md", ".markdown"},
                        "previewable": suffix in _PREVIEWABLE_SUFFIXES or suffix == "",
                    },
                )
            )
        for item in reversed(dirs_to_push):
            stack.append(item)
    entries.sort(key=lambda item: (-item[0], item[1]["path"]))
    return {
        "mission_id": mission_id,
        "workspace_root": str(root),
        "files": [item[1] for item in entries[:cap]],
        "truncated": len(entries) > cap,
    }


def read_workspace_file(runtime: Any, mission_id: str, rel_path: str, *, max_bytes: int = 200_000) -> dict[str, Any]:
    root = mission_workspace_dir(runtime, mission_id)
    rel_posix, resolved = _resolve_safe_rel_path(root, rel_path, allow_internal_symlinks=True)
    if not resolved.exists() or not resolved.is_file():
        raise DotsFileNotFound(f"workspace file not found: {rel_posix!r}")
    st = resolved.stat()
    cap = max(1024, min(int(max_bytes), 500_000))
    with resolved.open("rb") as fh:
        raw = fh.read(cap + 1)
    truncated = len(raw) > cap
    if truncated:
        raw = raw[:cap]
    is_binary = b"\x00" in raw
    text = "" if is_binary else redact_text(raw.decode("utf-8", errors="replace"))
    return {
        "mission_id": mission_id,
        "path": rel_posix,
        "size_bytes": int(st.st_size),
        "truncated": truncated,
        "binary": is_binary,
        "is_markdown": resolved.suffix.lower() in {".md", ".markdown"},
        "content": text,
        "obsidian_uri": build_obsidian_uri(root, rel_posix),
    }


def ingest_sources(
    runtime: Any,
    mission_id: str,
    files: list[dict[str, str]],
    *,
    actor: str = "user",
    tainted: bool = False,
    taint_origin: str = "",
) -> dict[str, Any]:
    """Safely upload user files into the agent-immutable `sources/` folder (all-or-nothing batch)."""
    runtime._ensure_workspace_writer_ownership()
    if not files:
        raise SourceEvidenceError("请至少提供一个素材文件")
    if len(files) > MAX_SOURCES_PER_BATCH:
        raise SourceEvidenceError(f"单次最多上传 {MAX_SOURCES_PER_BATCH} 个素材文件")
    if any(
        isinstance(item, dict)
        and (
            bool(str(item.get("content_base64") or "").strip())
            or Path(str(item.get("name") or item.get("filename") or "")).suffix.lower() in _RICH_SOURCE_SUFFIXES
            or len(str(item.get("content") or "").encode("utf-8")) > CHUNK_THRESHOLD_BYTES
        )
        for item in files
    ):
        from daedalus.harness.share_service import ingest_source_files_extended

        return ingest_source_files_extended(
            runtime,
            mission_id,
            files,
            actor=actor,
            tainted=tainted,
            taint_origin=taint_origin,
        )
    root = mission_workspace_dir(runtime, mission_id)
    batch = SourceBatch(root, runtime.blob_store)
    staged: list[tuple[dict[str, Any], str, str, dict[str, Any]]] = []
    try:
        for item in files:
            safe_name = sanitize_source_filename(str(item.get("name") or ""))
            clean_content = validate_source_content(safe_name, str(item.get("content") or ""))
            raw_bytes = clean_content.encode("utf-8")
            receipt = batch.add(safe_name, raw_bytes, media_type="text/plain; charset=utf-8")
            full_sha = sha256_text(clean_content)
            parsed = parse_markdown_document(clean_content)
            staged.append((receipt, safe_name, full_sha, parsed))

        def _record_taints_before_publish() -> None:
            if not tainted:
                return
            for receipt, _safe_name, full_sha, _parsed in staged:
                mark_source_tainted(
                    root,
                    receipt["path"],
                    content_sha256=full_sha,
                    raw_sha256=str(receipt.get("raw_sha256") or ""),
                    origin=taint_origin or actor,
                )

        with batch.install(before_publish=_record_taints_before_publish):
            ingested: list[dict[str, Any]] = []
            for receipt, safe_name, full_sha, parsed in staged:
                rel = receipt["path"]
                ingested.append(
                    {
                        "path": rel,
                        "name": safe_name,
                        "size_bytes": receipt["size_bytes"],
                        "sha256": full_sha,
                        "raw_sha256": str(receipt.get("raw_sha256") or full_sha),
                        "short_hash": short_hash(full_sha),
                        "previous_sha256": receipt["previous_sha256"],
                        "readonly_protected": True,
                        "tainted": bool(tainted),
                        "headings": parsed["headings"][:20],
                        "tags": parsed["tags"][:15],
                        "open_tasks_count": len(parsed["open_tasks"]),
                        "obsidian_uri": build_obsidian_uri(root, rel),
                    }
                )
    except BoundaryViolation as err:
        raise SourceEvidenceError(str(err)) from err
    runtime.events.publish(
        mission_id,
        "sources_ingested",
        {
            "actor": actor,
            "count": len(ingested),
            "tainted": bool(tainted),
            "sources": [
                {
                    "path": s["path"],
                    "sha256": s["sha256"],
                    "raw_sha256": s["raw_sha256"],
                    "previous_sha256": s["previous_sha256"],
                    "short_hash": s["short_hash"],
                    "size_bytes": s["size_bytes"],
                    "tainted": bool(tainted),
                    "headings": [h["text"] for h in s["headings"][:6]],
                }
                for s in ingested
            ],
        },
        actor=actor,
    )
    vault_info = find_obsidian_vault(root)
    return {"mission_id": mission_id, "obsidian_vault": vault_info[1] if vault_info else "", "sources": ingested}


def mount_shared_sources_to_mission(
    runtime: Any,
    target_mission_id: str,
    share_ids: Sequence[str],
    *,
    actor: str = "owner",
) -> list[dict[str, Any]]:
    """Safely mount authorized ShareItems read-only into `target_mission_id/sources/`."""
    runtime._ensure_workspace_writer_ownership()
    clean_target = str(target_mission_id or "").strip()
    if not clean_target:
        raise ProactiveActionError("target mission_id must be non-empty")
    mission_workspace_dir(runtime, clean_target)
    requested_ids = list(dict.fromkeys(str(s).strip() for s in share_ids if str(s).strip()))
    if not requested_ids:
        raise ProactiveActionError("未指定可挂载的收藏记录")
    by_id = {it.share_id: it for it in runtime.shares.get_shares_by_ids(requested_ids)}
    for sid in requested_ids:
        if sid not in by_id:
            raise ProactiveActionError(f"收藏记录不存在：{sid}")

    results: list[dict[str, Any]] = []
    for sid in requested_ids:
        item = by_id[sid]
        src_root = mission_workspace_dir(runtime, item.mission_id)
        if (src_root / "sources").is_symlink():
            raise ProactiveActionError(f"拒绝通过符号链接读取源目录：{item.mission_id}")
        rel_clean, resolved = _resolve_safe_rel_path(src_root, str(item.rel_path or ""), require_prefix="sources", exc_cls=ProactiveActionError)
        if not resolved.is_file():
            raise ProactiveActionError(f"源分享文件不存在或不可读取：{rel_clean!r}")
        st = resolved.stat()
        if st.st_size > MAX_SOURCE_UPLOAD_BYTES:
            raise ProactiveActionError(f"源分享文件过大（{st.st_size} bytes），超出只读挂载上限")
        raw_text = read_utf8_exact(resolved)
        disk_sha = sha256_text(redact_text(raw_text))
        expected_sha = str(item.blob_sha256 or "").strip()
        version_drifted = bool(expected_sha and disk_sha != expected_sha)

        if item.mission_id == clean_target and not version_drifted:
            results.append(
                {
                    **item.to_dict(),
                    "mounted_rel_path": rel_clean,
                    "mounted": True,
                    "already_in_mission": True,
                    "source_mission_id": item.mission_id,
                    "mounted_sha256": disk_sha,
                }
            )
            continue

        mount_text = raw_text
        if version_drifted:
            try:
                mount_text = runtime.blob_store.get_text(expected_sha)
            except (FileNotFoundError, ValueError) as blob_err:
                raise ProactiveActionError(f"源分享不可变版本缺失或已损坏（{expected_sha[:8]}）：{blob_err}") from blob_err
        source_sha = expected_sha or disk_sha
        disp_name = Path(item.original_filename or rel_clean).name
        prefix = f"recalled_{item.share_id}_"
        disp_path = Path(disp_name)
        suffix = disp_path.suffix[:16]
        max_stem = max(1, 120 - len(prefix) - len(suffix))
        safe_disp = f"{disp_path.stem[:max_stem]}{suffix}"
        mounted_name = sanitize_source_filename(f"{prefix}{safe_disp}")
        header = (
            "<!-- Daedalus Authorized Cross-Mission Share Mount\n"
            f"share_id: {item.share_id}\nsource_mission_id: {item.mission_id}\n"
            f"source_rel_path: {rel_clean}\nsource_sha256: {source_sha}\n"
            f"source_app: {item.source_app}\n-->\n\n"
        )
        mounted_content = header + mount_text
        if len(mounted_content.encode("utf-8")) > MAX_SOURCE_UPLOAD_BYTES:
            mounted_content = mount_text
        should_taint = is_source_tainted(src_root, rel_clean, content=mount_text) or str(item.source_app or "").lower() in {
            "bookmarklet",
            "web",
            "inbox",
        }
        ing_items = ingest_sources(
            runtime,
            clean_target,
            [{"name": mounted_name, "content": mounted_content}],
            actor=actor,
            tainted=should_taint,
            taint_origin=f"share:{item.source_app}",
        ).get("sources") or []
        mounted_info = ing_items[0] if ing_items else {}
        mounted_rel = str(mounted_info.get("path") or f"sources/{mounted_name}")
        mounted_sha = str(mounted_info.get("sha256") or sha256_text(mounted_content))
        results.append(
            {
                **item.to_dict(),
                "mounted_rel_path": mounted_rel,
                "mounted": True,
                "already_in_mission": False,
                "source_mission_id": item.mission_id,
                "mounted_sha256": mounted_sha,
            }
        )
    return results


def archive_workspace_source(runtime: Any, mission_id: str, rel_path: str, text: str) -> str:
    """Persist content-addressed historical copy of a local workspace/Obsidian source on first sight.

    Deduplicated in-memory and against the mission event log so repeated reads of unchanged notes
    emit zero redundant events while enabling historical diff when the note changes externally.
    """
    runtime._ensure_workspace_writer_ownership()
    norm_rel = normalize_path(str(rel_path or "").strip().replace("\\", "/").lstrip("/"))
    if (
        not norm_rel
        or not text
        or "\x00" in text
        or matches_any(ALWAYS_DENIED_PATHS, norm_rel)
        or Path(norm_rel).suffix.lower() in _DISALLOWED_SOURCE_SUFFIXES
    ):
        return ""
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > MAX_SOURCE_UPLOAD_BYTES:
        return ""
    try:
        assert_outbound_clean(norm_rel, where="archive_workspace_source_path")
        assert_outbound_clean(text, where=f"archive_workspace_source:{norm_rel}")
    except SecretInPayload:
        return ""
    full_sha = sha256_text(text)
    cache = getattr(runtime, "_archived_source_versions", None)
    lock = getattr(runtime, "_lock", None)
    key = (str(mission_id), norm_rel, full_sha)
    if cache is not None and lock is not None:
        with lock:
            if key in cache:
                return full_sha
    # Always ensure content-addressed bytes exist in BlobStore (O(1) no-op if already stored).
    runtime.blob_store.put_bytes(raw_bytes, media_type="text/plain; charset=utf-8")
    already_logged = False
    for evt in runtime.events.events_after(mission_id, 0):
        if evt.event_type == "source_snapshot_archived":
            if str(evt.payload.get("path") or "") == norm_rel and str(evt.payload.get("sha256") or "").lower() == full_sha:
                already_logged = True
                break
        elif evt.event_type == "sources_ingested":
            for src in evt.payload.get("sources") or ():
                if isinstance(src, dict) and str(src.get("path") or "") == norm_rel and str(src.get("sha256") or "").lower() == full_sha:
                    already_logged = True
                    break
            if already_logged:
                break
    if not already_logged:
        tainted_flag = False
        try:
            root = mission_workspace_dir(runtime, mission_id)
            tainted_flag = is_source_tainted(root, norm_rel, content=text, content_sha256=full_sha)
        except Exception:  # noqa: BLE001
            tainted_flag = False
        runtime.events.publish(
            mission_id,
            "source_snapshot_archived",
            {
                "path": norm_rel,
                "sha256": full_sha,
                "blob_sha256": full_sha,
                "short_hash": short_hash(full_sha),
                "size_bytes": len(raw_bytes),
                "tainted": tainted_flag,
            },
            actor="source_archiver",
        )
    if cache is not None and lock is not None:
        with lock:
            if len(cache) > 4096:
                cache.clear()
            cache.add(key)
    return full_sha


def resolve_historical_source_text(runtime: Any, mission_id: str, rel_path: str, expected_hash: str) -> str:
    prefix = expected_hash.strip().lower()
    if len(prefix) < 6 or any(c not in "0123456789abcdef" for c in prefix):
        return ""
    norm_rel = rel_path.strip().replace("\\", "/").lstrip("/")
    preferred, fallback = [], []
    for evt in runtime.events.events_after(mission_id, 0):
        if evt.event_type == "sources_ingested":
            for src in evt.payload.get("sources") or ():
                if not isinstance(src, dict):
                    continue
                src_path = str(src.get("path") or "").strip().replace("\\", "/").lstrip("/")
                for key in ("sha256", "previous_sha256"):
                    cand = str(src.get(key) or "").strip().lower()
                    if len(cand) == 64 and cand.startswith(prefix):
                        (preferred if src_path == norm_rel else fallback).append(cand)
        elif evt.event_type == "source_snapshot_archived":
            src_path = str(evt.payload.get("path") or "").strip().replace("\\", "/").lstrip("/")
            cand = str(evt.payload.get("sha256") or "").strip().lower()
            if len(cand) == 64 and cand.startswith(prefix):
                (preferred if src_path == norm_rel else fallback).append(cand)
    for full_sha in (*preferred, *fallback):
        try:
            return runtime.blob_store.get_text(full_sha)
        except (FileNotFoundError, ValueError, OSError):
            continue
    return ""


def get_source_snippet(runtime: Any, mission_id: str, rel_path: str, *, heading: str = "", expected_hash: str = "") -> dict[str, Any]:
    root = mission_workspace_dir(runtime, mission_id)
    historical_text = resolve_historical_source_text(runtime, mission_id, rel_path, expected_hash) if expected_hash.strip() else ""
    try:
        snip = extract_source_snippet(root, rel_path, heading=heading, expected_hash=expected_hash, historical_text=historical_text)
    except FileNotFoundError as error:
        raise DotsFileNotFound(str(error)) from error
    except BoundaryViolation as error:
        raise DotsRuntimeError(str(error)) from error
    # Opportunistically archive current version of read-only / Obsidian workspace notes
    # so future external edits can display side-by-side historical diff.
    snip_path = str(snip.get("path") or "")
    if snip_path and not (snip_path.startswith("drafts/") or snip_path.startswith("reports/")):
        try:
            resolved = (root / snip_path).resolve()
            if (
                resolved.is_relative_to(root)
                and resolved.is_file()
                and not resolved.is_symlink()
                and resolved.stat().st_size <= MAX_SOURCE_UPLOAD_BYTES
            ):
                raw_bytes = resolved.read_bytes()
                if b"\x00" not in raw_bytes:
                    archive_workspace_source(runtime, mission_id, snip_path, raw_bytes.decode("utf-8", errors="replace"))
        except OSError:
            pass
    return {"mission_id": mission_id, **snip}


def read_authorized_blob(runtime: Any, mission_id: str, digest: str, *, offset: int = 0, limit: int = 128_000) -> dict[str, Any]:
    """Read a mission-authorized blob (e.g. full >32K answer or archived tool payload)."""
    if runtime.missions.get_mission(mission_id) is None:
        raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
    raw = digest.strip().lower()
    if not (8 <= len(raw) <= 64) or any(c not in "0123456789abcdef" for c in raw):
        raise DotsRuntimeError("invalid blob digest")
    authorized = runtime._mission_authorized_blobs(mission_id)
    matches = [full for full in authorized if full.startswith(raw)]
    if not matches:
        raise DotsFileNotFound(f"blob {raw!r} is not authorized for mission {mission_id!r}")
    if len(matches) > 1:
        raise DotsRuntimeError(f"ambiguous blob prefix {raw!r}")
    full_sha = matches[0]
    try:
        text = runtime.blob_store.get_text(full_sha)
    except (FileNotFoundError, ValueError, OSError) as error:
        raise DotsFileNotFound(f"blob not found: {full_sha}") from error
    start = max(0, int(offset))
    cap = max(256, min(int(limit), 256_000))
    chunk = redact_text(text[start : start + cap])
    return {
        "mission_id": mission_id,
        "sha256": full_sha,
        "tainted": bool(authorized[full_sha]),
        "offset": start,
        "total_chars": len(text),
        "truncated": (start + len(chunk)) < len(text),
        "content": chunk,
    }
