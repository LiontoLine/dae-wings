"""Execution workspace abstraction decoupling Dots from mandatory Git repositories.

A personal agent operates on ordinary local directories, ephemeral scratch
workspaces, AND Git repositories. LocalDirWorkspace enforces path-escape
protection, platform ALWAYS_DENIED_PATHS, and pre-write deduplicated undo
snapshots backed by ContentAddressedBlobStore so L1 local edits remain safely
reversible without Git.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from daedalus.domain.ids import new_id, utc_now
from daedalus.domain.pathglob import matches_any, normalize_path
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import WorkspaceKind
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox
from daedalus.security.boundary import ALWAYS_DENIED_PATHS


@dataclass(frozen=True, slots=True)
class SnapshotRecord:
    """Reversible pre-edit snapshot of one workspace-relative file."""

    snapshot_id: str
    relative_path: str
    existed: bool
    previous_blob_sha256: str = ""
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "relative_path": self.relative_path,
            "existed": bool(self.existed),
            "previous_blob_sha256": self.previous_blob_sha256,
            "created_at": self.created_at,
        }

    @staticmethod
    def from_dict(raw: dict[str, Any]) -> SnapshotRecord:
        return SnapshotRecord(
            snapshot_id=str(raw.get("snapshot_id") or ""),
            relative_path=normalize_path(str(raw.get("relative_path") or "")),
            existed=bool(raw.get("existed", False)),
            previous_blob_sha256=str(raw.get("previous_blob_sha256") or "").strip().lower(),
            created_at=str(raw.get("created_at") or ""),
        )


@runtime_checkable
class ExecutionWorkspace(Protocol):
    """Minimal workspace contract shared by all Dots tools."""

    kind: WorkspaceKind
    root: Path

    def resolve_path(self, relative_path: str, *, for_write: bool = False) -> Path: ...

    def read_text(self, relative_path: str, *, max_bytes: int = 256_000) -> str: ...

    def write_text(self, relative_path: str, content: str) -> SnapshotRecord: ...

    def delete_file(self, relative_path: str) -> SnapshotRecord: ...

    def rollback_snapshot(self, snapshot: SnapshotRecord) -> None: ...


class LocalDirWorkspace:
    """Boundary-enforced non-Git directory workspace with deduplicated undo snapshots."""

    kind: WorkspaceKind = WorkspaceKind.LOCAL_DIR

    def __init__(
        self,
        root: Path | str,
        *,
        blob_store: ContentAddressedBlobStore,
        writable_globs: tuple[str, ...] = ("**",),
        readonly_globs: tuple[str, ...] = ("sources/**",),
        ephemeral: bool = False,
    ) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.blob_store = blob_store
        self.writable_globs = writable_globs
        self.readonly_globs = readonly_globs
        if ephemeral:
            self.kind = WorkspaceKind.EPHEMERAL

    def resolve_path(self, relative_path: str, *, for_write: bool = False) -> Path:
        raw = str(relative_path or "").replace("\\", "/").strip()
        if not raw or raw.startswith("/") or raw.startswith("~"):
            raise BoundaryViolation(f"workspace path must be relative: {relative_path!r}")
        if any(part == ".." for part in raw.split("/")):
            raise BoundaryViolation(f"path escapes workspace root: {relative_path!r}")
        normalized = normalize_path(raw)
        if not normalized:
            raise BoundaryViolation(f"workspace path must not be empty: {relative_path!r}")
        if matches_any(ALWAYS_DENIED_PATHS, normalized):
            raise BoundaryViolation(f"path denied by platform policy: {normalized}")

        raw_target = self.root / normalized
        if for_write and raw_target.is_symlink():
            raise BoundaryViolation(f"refusing to write through a leaf symlink: {relative_path!r}")
        candidate = raw_target.resolve()
        try:
            rel_resolved = candidate.relative_to(self.root).as_posix()
        except ValueError:
            raise BoundaryViolation(f"resolved path (including symlinks) escapes workspace root: {relative_path!r}") from None

        if matches_any(ALWAYS_DENIED_PATHS, rel_resolved):
            raise BoundaryViolation(f"resolved path denied by platform policy: {rel_resolved}")
        if for_write and self.readonly_globs and matches_any(self.readonly_globs, rel_resolved):
            raise BoundaryViolation(f"path is protected read-only source and cannot be modified: {rel_resolved}")
        if for_write and self.writable_globs and not matches_any(self.writable_globs, rel_resolved):
            raise BoundaryViolation(f"path outside workspace writable scope: {rel_resolved}")
        return candidate

    def ingest_source(self, safe_filename: str, content: str) -> tuple[str, Path]:
        """Host-controlled write into the agent-immutable `sources/` folder with immutable version archiving."""
        rel = normalize_path(f"sources/{safe_filename}")
        if not rel.startswith("sources/") or "/" in rel[len("sources/") :]:
            raise BoundaryViolation(f"invalid source filename: {safe_filename!r}")
        if matches_any(ALWAYS_DENIED_PATHS, rel):
            raise BoundaryViolation(f"source path denied by platform policy: {rel}")
        sources_dir = (self.root / "sources").resolve()
        if not sources_dir.is_relative_to(self.root):
            raise BoundaryViolation("sources directory escapes workspace root")
        sources_dir.mkdir(parents=True, exist_ok=True)
        target = (sources_dir / rel[len("sources/") :]).resolve()
        if not target.is_relative_to(sources_dir):
            raise BoundaryViolation(f"source target escapes sources/: {safe_filename!r}")
        if target.exists() and target.is_symlink():
            raise BoundaryViolation(f"symlink source refused: {safe_filename!r}")
        # Archive previous version immutably in ContentAddressedBlobStore before overwriting
        # so historical citations (`@short_hash`) can always retrieve the exact original text.
        if target.is_file():
            prev_bytes = target.read_bytes()
            self.blob_store.put_bytes(prev_bytes, media_type="text/plain; charset=utf-8")
        new_bytes = content.encode("utf-8")
        self.blob_store.put_bytes(new_bytes, media_type="text/plain; charset=utf-8")
        target.write_bytes(new_bytes)
        return rel, target

    def read_text(self, relative_path: str, *, max_bytes: int = 256_000) -> str:
        path = self.resolve_path(relative_path, for_write=False)
        if not path.is_file():
            raise FileNotFoundError(f"file not found in workspace: {relative_path}")
        raw = path.read_bytes()
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
        return raw.decode("utf-8", errors="replace")

    def _capture_snapshot(self, path: Path, relative_path: str) -> SnapshotRecord:
        snap_id = new_id("snap")
        now = utc_now()
        if path.is_file():
            ref = self.blob_store.put_bytes(path.read_bytes())
            return SnapshotRecord(
                snapshot_id=snap_id,
                relative_path=normalize_path(relative_path),
                existed=True,
                previous_blob_sha256=ref.sha256,
                created_at=now,
            )
        return SnapshotRecord(
            snapshot_id=snap_id,
            relative_path=normalize_path(relative_path),
            existed=False,
            previous_blob_sha256="",
            created_at=now,
        )

    def write_text(self, relative_path: str, content: str) -> SnapshotRecord:
        path = self.resolve_path(relative_path, for_write=True)
        snapshot = self._capture_snapshot(path, relative_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return snapshot

    def delete_file(self, relative_path: str) -> SnapshotRecord:
        path = self.resolve_path(relative_path, for_write=True)
        snapshot = self._capture_snapshot(path, relative_path)
        if path.is_file():
            path.unlink()
        return snapshot

    def rollback_snapshot(self, snapshot: SnapshotRecord) -> None:
        path = self.resolve_path(snapshot.relative_path, for_write=True)
        if snapshot.existed:
            previous = self.blob_store.get_bytes(snapshot.previous_blob_sha256)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(previous)
        else:
            path.unlink(missing_ok=True)


class GitWorkspace:
    """Thin ExecutionWorkspace adapter wrapping Daedalus's existing GitSandbox."""

    kind: WorkspaceKind = WorkspaceKind.GIT_REPO

    def __init__(
        self,
        sandbox: GitSandbox,
        *,
        blob_store: ContentAddressedBlobStore,
        writable_globs: tuple[str, ...] = ("**",),
    ) -> None:
        self.sandbox = sandbox
        self._delegate = LocalDirWorkspace(
            sandbox.worktree_path,
            blob_store=blob_store,
            writable_globs=writable_globs,
        )
        self.root = self._delegate.root

    def resolve_path(self, relative_path: str, *, for_write: bool = False) -> Path:
        return self._delegate.resolve_path(relative_path, for_write=for_write)

    def read_text(self, relative_path: str, *, max_bytes: int = 256_000) -> str:
        return self._delegate.read_text(relative_path, max_bytes=max_bytes)

    def write_text(self, relative_path: str, content: str) -> SnapshotRecord:
        return self._delegate.write_text(relative_path, content)

    def delete_file(self, relative_path: str) -> SnapshotRecord:
        return self._delegate.delete_file(relative_path)

    def rollback_snapshot(self, snapshot: SnapshotRecord) -> None:
        self._delegate.rollback_snapshot(snapshot)
