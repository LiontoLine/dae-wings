"""Execution workspace abstraction decoupling Dots from mandatory Git repositories.

A personal agent operates on ordinary local directories, ephemeral scratch
workspaces, AND Git repositories. LocalDirWorkspace enforces path-escape
protection, platform ALWAYS_DENIED_PATHS, and pre-write deduplicated undo
snapshots backed by ContentAddressedBlobStore so L1 local edits remain safely
reversible without Git.
"""

from __future__ import annotations

import os
import tempfile
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Any, Protocol, runtime_checkable

from daedalus.domain.ids import new_id, utc_now
from daedalus.domain.pathglob import matches_any, normalize_path
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import WorkspaceKind
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore, validate_storage_path
from daedalus.infrastructure.fs_atomic import atomic_bytes
from daedalus.infrastructure.git_sandbox import GitSandbox
from daedalus.security.boundary import ALWAYS_DENIED_PATHS

# Runtime ownership excludes other processes. Different sessions and HTTP requests
# can still construct independent workspaces and snapshot ledgers over the same files.
workspace_edit_lock = RLock()


class SourceBatch:
    """Validate and stage an entire batch of `sources/` writes before touching disk or BlobStore.

    Guarantees zero partial files, zero orphan blobs, and zero symlink/traversal escapes
    when any single file in the batch is rejected.
    """

    def __init__(self, root: Path, blob_store: ContentAddressedBlobStore) -> None:
        raw_root = Path(root)
        validate_storage_path(raw_root, directory=True)
        self.root = raw_root.resolve()
        self.sources_dir = self.root / "sources"
        if self.sources_dir.exists() or self.sources_dir.is_symlink():
            validate_storage_path(self.sources_dir, directory=True, within=self.root)
        self.blob_store = blob_store
        self._blob_batch = blob_store.batch()
        self._seen_keys: set[str] = set()
        self._items: list[tuple[str, str, Path, bytes]] = []

    def stage_blob(self, data: bytes, *, media_type: str = "application/octet-stream") -> str:
        return self._blob_batch.put_bytes(data, media_type=media_type).sha256

    def stage_json_blob(self, payload: Any, *, redact_secrets: bool = True) -> str:
        return self._blob_batch.put_json(payload, redact_secrets=redact_secrets).sha256

    def add(
        self,
        safe_filename: str,
        raw_bytes: bytes,
        *,
        media_type: str = "application/octet-stream",
    ) -> dict[str, Any]:
        rel = normalize_path(f"sources/{safe_filename}")
        if not rel.startswith("sources/") or "/" in rel[len("sources/") :]:
            raise BoundaryViolation(f"invalid source filename: {safe_filename!r}")
        if matches_any(ALWAYS_DENIED_PATHS, rel.casefold()):
            raise BoundaryViolation(f"source path denied by platform policy: {rel}")
        norm_key = unicodedata.normalize("NFC", rel[len("sources/") :]).casefold()
        if norm_key in self._seen_keys:
            raise BoundaryViolation(f"duplicate source filename in batch: {safe_filename!r}")
        self._seen_keys.add(norm_key)

        target = self.sources_dir / rel[len("sources/") :]
        if target.parent != self.sources_dir:
            raise BoundaryViolation(f"source target escapes sources/: {safe_filename!r}")
        validate_storage_path(target, within=self.root)

        previous_sha = ""
        if target.exists():
            prev_bytes = target.read_bytes()
            previous_sha = self._blob_batch.put_bytes(prev_bytes, media_type="application/octet-stream").sha256

        raw_sha = self._blob_batch.put_bytes(raw_bytes, media_type=media_type).sha256
        self._items.append((rel, safe_filename, target, raw_bytes))
        return {
            "path": rel,
            "name": safe_filename,
            "previous_sha256": previous_sha,
            "raw_sha256": raw_sha,
            "size_bytes": len(raw_bytes),
        }

    @contextmanager
    def install(self, *, before_publish: Callable[[], None] | None = None) -> Iterator[list[tuple[str, Path]]]:
        """Atomically persist all staged blobs and files; runs `before_publish` (e.g. taint ledger) strictly BEFORE `os.replace`."""
        with workspace_edit_lock:
            validate_storage_path(self.root, directory=True)
            if self.sources_dir.exists() or self.sources_dir.is_symlink():
                validate_storage_path(self.sources_dir, directory=True, within=self.root)
            for _rel, _name, target, _data in self._items:
                validate_storage_path(target, within=self.root)

            created_sources_dir = not self.sources_dir.exists()
            self.sources_dir.mkdir(parents=True, exist_ok=True)
            staged_temps: list[tuple[Path, Path, bytes | None]] = []
            swapped: list[tuple[Path, bytes | None]] = []
            try:
                for _rel, _name, target, data in self._items:
                    prior = target.read_bytes() if target.is_file() else None
                    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(self.sources_dir))
                    tmp_path = Path(tmp_name)
                    try:
                        with os.fdopen(fd, "wb") as out:
                            out.write(data)
                            out.flush()
                            os.fsync(out.fileno())
                    except BaseException:
                        tmp_path.unlink(missing_ok=True)
                        raise
                    staged_temps.append((tmp_path, target, prior))

                self._blob_batch.commit()
                if before_publish is not None:
                    before_publish()
                for tmp_path, target, prior in staged_temps:
                    validate_storage_path(target, within=self.root)
                    os.replace(tmp_path, target)
                    swapped.append((target, prior))
                yield [(rel, target) for rel, _name, target, _data in self._items]
            except BaseException:
                for target, prior in reversed(swapped):
                    with suppress(OSError):
                        if prior is None:
                            target.unlink(missing_ok=True)
                        else:
                            atomic_bytes(target, prior)
                if created_sources_dir:
                    with suppress(OSError):
                        if not any(self.sources_dir.iterdir()):
                            self.sources_dir.rmdir()
                raise
            finally:
                for tmp_path, _target, _prior in staged_temps:
                    with suppress(OSError):
                        tmp_path.unlink(missing_ok=True)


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

    _INTERNAL_PROTECTED_GLOBS: tuple[str, ...] = (
        ".service/**",
        "**/.service/**",
        ".dots_snapshots/**",
        "**/.dots_snapshots/**",
        ".dots_pending/**",
        "**/.dots_pending/**",
        ".demo_sandbox/**",
        "**/.demo_sandbox/**",
        ".runtime_writer.lock",
        "**/.runtime_writer.lock",
    )

    def resolve_path(self, relative_path: str, *, for_write: bool = False) -> Path:
        raw = str(relative_path or "").replace("\\", "/").strip()
        if not raw or raw.startswith("/") or raw.startswith("~"):
            raise BoundaryViolation(f"workspace path must be relative: {relative_path!r}")
        if any(part == ".." for part in raw.split("/")):
            raise BoundaryViolation(f"path escapes workspace root: {relative_path!r}")
        normalized = normalize_path(raw)
        if not normalized:
            raise BoundaryViolation(f"workspace path must not be empty: {relative_path!r}")
        if matches_any(ALWAYS_DENIED_PATHS, normalized) or matches_any(self._INTERNAL_PROTECTED_GLOBS, normalized):
            raise BoundaryViolation(f"path denied by platform policy: {normalized}")

        raw_target = self.root / normalized
        if for_write:
            if raw_target.is_symlink():
                raise BoundaryViolation(f"refusing to write through a symbolic link: {relative_path!r}")
            cur = self.root
            for part in normalized.split("/")[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    cur_resolved = cur.resolve()
                    try:
                        cur_rel = cur_resolved.relative_to(self.root).as_posix()
                    except ValueError:
                        raise BoundaryViolation(f"refusing to write through escaping symbolic link: {relative_path!r}") from None
                    if (
                        matches_any(ALWAYS_DENIED_PATHS, cur_rel)
                        or matches_any(ALWAYS_DENIED_PATHS, f"{cur_rel}/_")
                        or matches_any(self._INTERNAL_PROTECTED_GLOBS, cur_rel)
                        or matches_any(self._INTERNAL_PROTECTED_GLOBS, f"{cur_rel}/_")
                        or (self.readonly_globs and matches_any(self.readonly_globs, f"{cur_rel}/_"))
                    ):
                        raise BoundaryViolation(f"refusing to write through protected symbolic link: {relative_path!r}")
        candidate = raw_target.resolve()
        try:
            rel_resolved = candidate.relative_to(self.root).as_posix()
        except ValueError:
            raise BoundaryViolation(f"resolved path (including symlinks) escapes workspace root: {relative_path!r}") from None

        if matches_any(ALWAYS_DENIED_PATHS, rel_resolved) or matches_any(self._INTERNAL_PROTECTED_GLOBS, rel_resolved):
            raise BoundaryViolation(f"resolved path denied by platform policy: {rel_resolved}")
        if for_write and self.readonly_globs and matches_any(self.readonly_globs, rel_resolved):
            raise BoundaryViolation(f"path is protected read-only source and cannot be modified: {rel_resolved}")
        if for_write and self.writable_globs and not matches_any(self.writable_globs, rel_resolved):
            raise BoundaryViolation(f"path outside workspace writable scope: {rel_resolved}")
        return candidate

    def ingest_source(self, safe_filename: str, content: str) -> tuple[str, Path]:
        """Host-controlled write into the agent-immutable `sources/` folder with immutable version archiving."""
        batch = SourceBatch(self.root, self.blob_store)
        receipt = batch.add(safe_filename, content.encode("utf-8"))
        with batch.install():
            rel = receipt["path"]
            return rel, self.root / rel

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
        with workspace_edit_lock:
            path = self.resolve_path(relative_path, for_write=True)
            snapshot = self._capture_snapshot(path, relative_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            return snapshot

    def delete_file(self, relative_path: str) -> SnapshotRecord:
        with workspace_edit_lock:
            path = self.resolve_path(relative_path, for_write=True)
            snapshot = self._capture_snapshot(path, relative_path)
            if path.is_file():
                path.unlink()
            return snapshot

    def rollback_snapshot(self, snapshot: SnapshotRecord) -> None:
        with workspace_edit_lock:
            path = self.resolve_path(snapshot.relative_path, for_write=True)
            if path != self.root / normalize_path(snapshot.relative_path):
                raise BoundaryViolation("snapshot path changed through a symbolic link")
            if snapshot.existed:
                previous = self.blob_store.get_bytes(snapshot.previous_blob_sha256)
                atomic_bytes(path, previous)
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
