"""Built-in reversible filesystem tools backed by ExecutionWorkspace + MetaSpec."""

from __future__ import annotations

import json
from typing import Any

from daedalus.domain.pathglob import matches_any, normalize_path
from daedalus.domain.spec import MetaSpec
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.workspace import ExecutionWorkspace, SnapshotRecord
from daedalus.security.boundary import ALWAYS_DENIED_PATHS


def _is_sensitive_path(relative_path: str, *, is_dir: bool = False) -> bool:
    """True when `relative_path` or a sensitive directory subtree matches `ALWAYS_DENIED_PATHS`."""
    norm = normalize_path(relative_path)
    if not norm:
        return False
    if matches_any(ALWAYS_DENIED_PATHS, norm):
        return True
    return bool(is_dir and matches_any(ALWAYS_DENIED_PATHS, f"{norm}/_"))


class SnapshotLedger:
    """In-memory index of pre-edit workspace snapshots for safe one-call rollback."""

    def __init__(self) -> None:
        self._records: dict[str, SnapshotRecord] = {}

    def record(self, snapshot: SnapshotRecord) -> None:
        self._records[snapshot.snapshot_id] = snapshot

    def get(self, snapshot_id: str) -> SnapshotRecord | None:
        return self._records.get(snapshot_id)

    def list_ids(self) -> list[str]:
        return list(self._records)

    def all_blob_digests(self) -> set[str]:
        """Return all SHA-256 blob digests currently pinned by live undo snapshots."""
        return {
            rec.previous_blob_sha256.strip().lower()
            for rec in self._records.values()
            if rec.previous_blob_sha256 and len(rec.previous_blob_sha256.strip()) == 64
        }


def register_filesystem_tools(
    registry: ToolRegistry,
    workspace: ExecutionWorkspace,
    *,
    meta: MetaSpec | None = None,
    snapshots: SnapshotLedger | None = None,
) -> SnapshotLedger:
    """Register `fs_read`, `fs_list`, `fs_write`, `fs_delete`, and `fs_rollback`."""
    ledger = snapshots if snapshots is not None else SnapshotLedger()
    meta_spec = meta or MetaSpec.default()

    def _assert_meta_writable(relative_path: str) -> None:
        norm = normalize_path(relative_path)
        if meta_spec.is_protected(norm):
            raise BoundaryViolation(f"path is protected by Meta-Spec and cannot be modified: {norm}")
        if not meta_spec.is_agent_writable(norm):
            raise BoundaryViolation(f"path is outside Meta-Spec agent-writable scope: {norm}")

    def _handle_read(args: dict[str, Any]) -> ToolResult:
        path = str(args["path"])
        max_bytes = int(args.get("max_bytes", 128_000))
        content = workspace.read_text(path, max_bytes=max_bytes)
        return ToolResult(call_id="", tool_name="fs_read", ok=True, output=content)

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
