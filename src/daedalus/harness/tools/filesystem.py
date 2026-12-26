"""Built-in reversible filesystem tools backed by ExecutionWorkspace + MetaSpec."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from daedalus.domain.pathglob import matches_any, normalize_path
from daedalus.domain.spec import MetaSpec
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.evidence import assert_source_bytes_clean, is_source_tainted, sha256_text
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.workspace import (
    BoundedReadObject,
    ExecutionWorkspace,
    LocalDirWorkspace,
    SnapshotRecord,
    _canonical_disk_relative,
    workspace_edit_lock,
)
from daedalus.infrastructure.fs_atomic import atomic_json
from daedalus.security.boundary import ALWAYS_DENIED_PATHS
from daedalus.security.outbound import scan_text


def _is_sensitive_path(relative_path: str, *, is_dir: bool = False) -> bool:
    """True when `relative_path` or a sensitive directory subtree matches `ALWAYS_DENIED_PATHS`."""
    norm = normalize_path(relative_path)
    if not norm:
        return False
    if matches_any(ALWAYS_DENIED_PATHS, norm, case_sensitive=False):
        return True
    return bool(is_dir and matches_any(ALWAYS_DENIED_PATHS, f"{norm}/_", case_sensitive=False))


class SnapshotLedger:
    """Durable (SQLite `draft_snapshots`, JSON file, or in-memory) index of pre-edit snapshots."""

    def __init__(
        self,
        *,
        persist_path: Path | None = None,
        store: Any = None,
        mission_id: str = "",
        max_records: int = 200,
    ) -> None:
        self._lock = threading.RLock()
        self._persist_path = Path(persist_path).resolve() if persist_path is not None else None
        self._store = store
        self._mission_id = str(mission_id or "").strip()
        self._max_records = max(16, int(max_records))
        self._records: dict[str, SnapshotRecord] = {}
        self._load_from_store()
        self._load_from_disk()

    def _load_from_store(self) -> None:
        if self._store is None:
            return
        try:
            if self._mission_id:
                rows = self._store.connection.execute(
                    "SELECT payload_json FROM draft_snapshots WHERE mission_id = ? ORDER BY created_at ASC, rowid ASC",
                    (self._mission_id,),
                ).fetchall()
            else:
                rows = self._store.connection.execute(
                    "SELECT payload_json FROM draft_snapshots ORDER BY created_at ASC, rowid ASC",
                ).fetchall()
        except Exception:  # noqa: BLE001 - tolerate pre-migration store handles during startup
            return
        loaded: dict[str, SnapshotRecord] = {}
        for row in rows[-self._max_records :]:
            try:
                item = json.loads(str(row[0] or "{}"))
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            rec = SnapshotRecord.from_dict(item)
            if rec.snapshot_id and rec.relative_path:
                loaded[rec.snapshot_id] = rec
        if loaded:
            self._records.update(loaded)

    def _save_to_store_locked(self, snapshot: SnapshotRecord) -> None:
        if self._store is None:
            return
        from daedalus.domain.ids import utc_now

        payload = json.dumps(snapshot.to_dict(), ensure_ascii=False, sort_keys=True)
        now = snapshot.created_at or utc_now()
        with self._store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO draft_snapshots (
                    snapshot_id, mission_id, relative_path, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(snapshot_id) DO UPDATE SET
                    mission_id = excluded.mission_id,
                    relative_path = excluded.relative_path,
                    payload_json = excluded.payload_json
                """,
                (
                    snapshot.snapshot_id,
                    self._mission_id,
                    normalize_path(snapshot.relative_path),
                    payload,
                    now,
                ),
            )
            if self._mission_id:
                connection.execute(
                    """
                    DELETE FROM draft_snapshots
                    WHERE mission_id = ? AND snapshot_id NOT IN (
                        SELECT snapshot_id FROM draft_snapshots
                        WHERE mission_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?
                    )
                    """,
                    (self._mission_id, self._mission_id, self._max_records),
                )

    def _load_from_disk(self) -> None:
        if self._persist_path is None or not self._persist_path.is_file():
            return
        try:
            raw = json.loads(self._persist_path.read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError):
            return
        if not isinstance(raw, list):
            return
        loaded: dict[str, SnapshotRecord] = {}
        for item in raw[-self._max_records :]:
            if not isinstance(item, dict):
                continue
            rec = SnapshotRecord.from_dict(item)
            if rec.snapshot_id and rec.relative_path:
                loaded[rec.snapshot_id] = rec
        self._records.update(loaded)

    def _save_to_disk_locked(self) -> None:
        if self._persist_path is None:
            return
        rows = [rec.to_dict() for rec in list(self._records.values())[-self._max_records :]]
        self._persist_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(self._persist_path, rows)

    def record(self, snapshot: SnapshotRecord) -> None:
        with workspace_edit_lock, self._lock:
            self._load_from_store()
            self._load_from_disk()
            self._records[snapshot.snapshot_id] = snapshot
            if len(self._records) > self._max_records:
                excess = len(self._records) - self._max_records
                for old_key in list(self._records.keys())[:excess]:
                    self._records.pop(old_key, None)
            self._save_to_store_locked(snapshot)
            self._save_to_disk_locked()

    def get(self, snapshot_id: str) -> SnapshotRecord | None:
        with self._lock:
            rec = self._records.get(snapshot_id)
            if rec is None and (self._store is not None or self._persist_path is not None):
                self._load_from_store()
                self._load_from_disk()
                rec = self._records.get(snapshot_id)
            return rec

    def list_ids(self) -> list[str]:
        with self._lock:
            if self._store is not None:
                self._load_from_store()
            if self._persist_path is not None:
                self._load_from_disk()
            return list(self._records)

    def list_records(self, *, rel_path: str = "", limit: int = 50) -> list[SnapshotRecord]:
        """Return newest-first undo snapshots, optionally filtered to one workspace-relative path."""
        norm_filter = normalize_path(rel_path) if rel_path.strip() else ""
        with self._lock:
            if self._store is not None:
                self._load_from_store()
            if self._persist_path is not None:
                self._load_from_disk()
            items = list(reversed(self._records.values()))
        if norm_filter:
            items = [rec for rec in items if normalize_path(rec.relative_path) == norm_filter]
        return items[: max(1, min(int(limit), 200))]

    def all_blob_digests(self) -> set[str]:
        """Return all SHA-256 blob digests currently pinned by live undo snapshots."""
        with self._lock:
            if self._store is not None:
                self._load_from_store()
            if self._persist_path is not None:
                self._load_from_disk()
            records = list(self._records.values())
        return {
            rec.previous_blob_sha256.strip().lower()
            for rec in records
            if rec.previous_blob_sha256 and len(rec.previous_blob_sha256.strip()) == 64
        }


def register_filesystem_tools(
    registry: ToolRegistry,
    workspace: ExecutionWorkspace,
    *,
    meta: MetaSpec | None = None,
    snapshots: SnapshotLedger | None = None,
    on_source_read: Callable[[str, str], None] | None = None,
    authoritative_taint_check: Callable[[str, str, str], bool] | None = None,
) -> SnapshotLedger:
    """Register `fs_read`, `fs_list`, `fs_write`, `fs_delete`, and `fs_rollback`."""
    ledger = snapshots if snapshots is not None else SnapshotLedger()
    meta_spec = meta or MetaSpec.default()

    def _assert_meta_writable(relative_path: str) -> None:
        norm = normalize_path(relative_path)
        root_resolved = workspace.root.resolve()
        logical_disk = _canonical_disk_relative(root_resolved, norm) or norm
        for cand in dict.fromkeys((norm, logical_disk)):
            if meta_spec.is_protected(cand):
                raise BoundaryViolation(f"path is protected by Meta-Spec and cannot be modified: {cand}")
            if not meta_spec.is_agent_writable(cand):
                raise BoundaryViolation(f"path is outside Meta-Spec agent-writable scope: {cand}")
        resolved = workspace.resolve_path(relative_path, for_write=True)
        try:
            resolved_rel = normalize_path(resolved.relative_to(root_resolved).as_posix())
        except ValueError:
            raise BoundaryViolation(f"resolved path escapes workspace root: {relative_path!r}") from None
        resolved_disk = _canonical_disk_relative(root_resolved, resolved_rel) or resolved_rel
        for cand in dict.fromkeys((resolved_rel, resolved_disk)):
            if meta_spec.is_protected(cand):
                raise BoundaryViolation(f"resolved path is protected by Meta-Spec and cannot be modified: {cand}")
            if not meta_spec.is_agent_writable(cand):
                raise BoundaryViolation(f"resolved path is outside Meta-Spec agent-writable scope: {cand}")

    def _read_single_bounded(path: str, max_bytes: int) -> BoundedReadObject:
        if isinstance(workspace, LocalDirWorkspace):
            return workspace.read_bounded_object(path, max_bytes=max_bytes)
        norm = normalize_path(path)
        root_resolved = workspace.root.resolve()
        resolved = workspace.resolve_path(path, for_write=False)
        try:
            resolved_rel = normalize_path(resolved.relative_to(root_resolved).as_posix())
        except ValueError:
            resolved_rel = norm
        logical_disk = _canonical_disk_relative(root_resolved, norm) or norm
        disk_rel = _canonical_disk_relative(root_resolved, resolved_rel) or resolved_rel
        cand_paths = tuple(dict.fromkeys(p for p in (norm, logical_disk, resolved_rel, disk_rel) if p))
        content = workspace.read_text(path, max_bytes=max_bytes)
        st_size = len(content.encode("utf-8"))
        st_nlink = 1
        truncated = False
        identity_uncertain = False
        with suppress(OSError):
            st = resolved.stat()
            st_size = int(st.st_size)
            st_nlink = int(st.st_nlink)
            truncated = st_size > max_bytes
            identity_uncertain = (st_nlink != 1) or truncated
        full_sha = sha256_text(content) if not truncated else ""
        return BoundedReadObject(
            logical_rel=norm,
            resolved_rel=resolved_rel,
            disk_rel=disk_rel,
            candidate_paths=cand_paths,
            resolved_path=resolved,
            content=content,
            full_text=content,
            full_raw_bytes=content.encode("utf-8") if not truncated else None,
            full_raw_sha256=full_sha,
            full_text_sha256=full_sha,
            size_bytes=st_size,
            st_nlink=st_nlink,
            truncated=truncated,
            identity_uncertain=identity_uncertain,
        )

    def _handle_read(args: dict[str, Any]) -> ToolResult:
        path = str(args["path"])
        max_bytes = int(args.get("max_bytes", 128_000))
        with workspace_edit_lock:
            obj = _read_single_bounded(path, max_bytes)
            slice_sha = sha256_text(obj.content)
            extra_hashes = tuple(
                dict.fromkeys(h for h in (obj.full_text_sha256, obj.full_raw_sha256, slice_sha) if h)
            )
            # Bind taint judgement to the SAME bounded file object across the UNION of logical,
            # resolved, and on-disk canonical paths AND full-file hashes (fail-closed if identity uncertain).
            tainted_source = bool(obj.identity_uncertain) or is_source_tainted(
                workspace.root,
                obj.logical_rel,
                content=obj.full_text,
                content_sha256=obj.full_text_sha256 or slice_sha,
                extra_paths=obj.candidate_paths,
                extra_hashes=extra_hashes,
            )
            if not tainted_source and authoritative_taint_check is not None:
                for cand_path in obj.candidate_paths:
                    if authoritative_taint_check(cand_path, obj.full_text, obj.full_text_sha256 or slice_sha):
                        tainted_source = True
                        break
                    if (
                        obj.full_raw_sha256
                        and obj.full_raw_sha256 != obj.full_text_sha256
                        and authoritative_taint_check(cand_path, obj.full_text, obj.full_raw_sha256)
                    ):
                        tainted_source = True
                        break
            is_draft_or_report = any(
                p.casefold().startswith(("drafts/", "reports/")) for p in obj.candidate_paths
            )
            if (
                on_source_read is not None
                and not obj.truncated
                and not obj.identity_uncertain
                and obj.full_raw_bytes is not None
                and 0 < len(obj.full_raw_bytes) <= min(max_bytes, 512_000)
                and obj.full_text
                and obj.resolved_rel
                and not is_draft_or_report
                and b"\x00" not in obj.full_raw_bytes
                and not scan_text(obj.full_text)
            ):
                with suppress(Exception):
                    # Archive ONLY the exact untruncated, single-link, secret-clean bytes read above (SEC-06).
                    assert_source_bytes_clean(obj.resolved_path.name, obj.full_raw_bytes)
                    on_source_read(obj.resolved_rel, obj.full_text)
        return ToolResult(call_id="", tool_name="fs_read", ok=True, output=obj.content, tainted=tainted_source)

    def _handle_list(args: dict[str, Any]) -> ToolResult:
        rel_dir = str(args.get("path", "") or "").strip()
        max_entries = min(500, max(1, int(args.get("max_entries", 200))))
        if rel_dir in ("", "."):
            base = workspace.root
        else:
            if _is_sensitive_path(rel_dir, is_dir=True):
                raise BoundaryViolation(f"path denied by platform policy: {normalize_path(rel_dir)}")
            base = workspace.resolve_path(rel_dir, for_write=False)
            try:
                base_rel = base.relative_to(workspace.root).as_posix()
            except ValueError:
                raise BoundaryViolation(f"resolved path escapes workspace root: {rel_dir!r}") from None
            if _is_sensitive_path(base_rel, is_dir=True):
                raise BoundaryViolation(f"resolved path denied by platform policy: {base_rel}")
        if not base.is_dir():
            return ToolResult(
                call_id="",
                tool_name="fs_list",
                ok=False,
                error=f"directory not found: {rel_dir or '.'}",
            )
        entries: list[str] = []
        root_resolved = workspace.root.resolve()
        for candidate in sorted(base.rglob("*")):
            if candidate.is_symlink():
                continue
            try:
                raw_rel_path = candidate.relative_to(workspace.root)
            except ValueError:
                continue
            # Skip anything beneath a symlinked intermediate directory as well.
            has_symlink_ancestor = False
            cur = workspace.root
            for part in raw_rel_path.parts:
                cur = cur / part
                if cur.is_symlink():
                    has_symlink_ancestor = True
                    break
            if has_symlink_ancestor:
                continue
            raw_rel = raw_rel_path.as_posix()
            is_dir = candidate.is_dir()
            if _is_sensitive_path(raw_rel, is_dir=is_dir):
                continue
            try:
                rel = candidate.resolve().relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_sensitive_path(rel, is_dir=is_dir):
                continue
            if is_dir:
                rel += "/"
            entries.append(rel)
            if len(entries) >= max_entries:
                break
        return ToolResult(
            call_id="",
            tool_name="fs_list",
            ok=True,
            output=json.dumps({"entries": entries, "count": len(entries)}, ensure_ascii=False),
        )

    def _handle_write(args: dict[str, Any]) -> ToolResult:
        path = str(args["path"])
        content = str(args["content"])
        _assert_meta_writable(path)
        snap = workspace.write_text(path, content)
        ledger.record(snap)
        return ToolResult(
            call_id="",
            tool_name="fs_write",
            ok=True,
            output=json.dumps(
                {
                    "path": snap.relative_path,
                    "bytes": len(content.encode("utf-8")),
                    "snapshot_id": snap.snapshot_id,
                    "existed_before": snap.existed,
                },
                ensure_ascii=False,
            ),
            snapshot_id=snap.snapshot_id,
            extra={"previous_blob_sha256": snap.previous_blob_sha256} if snap.previous_blob_sha256 else {},
        )

    def _handle_delete(args: dict[str, Any]) -> ToolResult:
        path = str(args["path"])
        _assert_meta_writable(path)
        snap = workspace.delete_file(path)
        ledger.record(snap)
        return ToolResult(
            call_id="",
            tool_name="fs_delete",
            ok=True,
            output=json.dumps(
                {
                    "path": snap.relative_path,
                    "existed_before": snap.existed,
                    "snapshot_id": snap.snapshot_id,
                },
                ensure_ascii=False,
            ),
            snapshot_id=snap.snapshot_id,
            extra={"previous_blob_sha256": snap.previous_blob_sha256} if snap.previous_blob_sha256 else {},
        )

    def _handle_rollback(args: dict[str, Any]) -> ToolResult:
        snap_id = str(args["snapshot_id"])
        snap = ledger.get(snap_id)
        if snap is None:
            return ToolResult(
                call_id="",
                tool_name="fs_rollback",
                ok=False,
                error=f"unknown snapshot_id: {snap_id!r}",
            )
        _assert_meta_writable(snap.relative_path)
        workspace.rollback_snapshot(snap)
        return ToolResult(
            call_id="",
            tool_name="fs_rollback",
            ok=True,
            output=json.dumps(
                {"rolled_back": snap.snapshot_id, "path": snap.relative_path},
                ensure_ascii=False,
            ),
            snapshot_id=snap.snapshot_id,
        )

    registry.register(
        ToolSpec(
            name="fs_read",
            description="Read a UTF-8 file inside the active workspace.",
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "minLength": 1},
                    "max_bytes": {"type": "integer", "minimum": 1, "maximum": 1_000_000},
                },
                "additionalProperties": False,
            },
        ),
        _handle_read,
        replace_existing=True,
    )
    registry.register(
        ToolSpec(
            name="fs_list",
            description="List files and directories inside the active workspace.",
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "max_entries": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "additionalProperties": False,
            },
        ),
        _handle_list,
        replace_existing=True,
    )
    registry.register(
        ToolSpec(
            name="fs_write",
            description=("Write a UTF-8 file inside the active workspace after saving an undo snapshot."),
            risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
            input_schema={
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": {"type": "string", "minLength": 1},
                    "content": {"type": "string"},
                },
                "additionalProperties": False,
            },
        ),
        _handle_write,
        replace_existing=True,
    )
    registry.register(
        ToolSpec(
            name="fs_delete",
            description="Delete a file inside the active workspace after saving an undo snapshot.",
            risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
            input_schema={
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string", "minLength": 1}},
                "additionalProperties": False,
            },
        ),
        _handle_delete,
        replace_existing=True,
    )
    registry.register(
        ToolSpec(
            name="fs_rollback",
            description=("Restore a file to its exact state before a previous fs_write or fs_delete."),
            risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
            input_schema={
                "type": "object",
                "required": ["snapshot_id"],
                "properties": {"snapshot_id": {"type": "string", "minLength": 1}},
                "additionalProperties": False,
            },
        ),
        _handle_rollback,
        replace_existing=True,
    )
    return ledger
