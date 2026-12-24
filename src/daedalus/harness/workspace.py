"""Execution workspace abstraction decoupling Dots from mandatory Git repositories.

A personal agent operates on ordinary local directories, ephemeral scratch
workspaces, AND Git repositories. LocalDirWorkspace enforces path-escape
protection, platform ALWAYS_DENIED_PATHS, and pre-write deduplicated undo
snapshots backed by ContentAddressedBlobStore so L1 local edits remain safely
reversible without Git.
"""

from __future__ import annotations

import os
import stat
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
from daedalus.domain.spec import MetaSpec
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import WorkspaceKind
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore, validate_storage_path
from daedalus.infrastructure.fs_atomic import atomic_bytes
from daedalus.infrastructure.git_sandbox import GitSandbox
from daedalus.security.boundary import ALWAYS_DENIED_PATHS
from daedalus.security.outbound import assert_outbound_clean

# Runtime ownership excludes other processes. Different sessions and HTTP requests
# can still construct independent workspaces and snapshot ledgers over the same files.
workspace_edit_lock = RLock()

_SNAPSHOT_MAX_BYTES = 16 * 1024 * 1024
_SNAPSHOT_OOXML_MAX_BYTES = 20 * 1024 * 1024
_OOXML_EXTS = frozenset({".docx", ".xlsx", ".pptx"})
_RICH_EXTS = frozenset({".docx", ".xlsx", ".pptx", ".eml", ".srt"})
_DISALLOWED_ARCHIVE_EXTS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".env"})


def _read_bounded_single_link_bytes(
    target: Path,
    rel_label: str,
    *,
    max_bytes: int | None = None,
) -> tuple[bytes, os.stat_result]:
    """Open `target` with `O_NOFOLLOW`, verify regular file + `st_nlink == 1`, and read bounded bytes."""
    suffix = target.suffix.lower()
    limit = int(max_bytes) if max_bytes is not None else (_SNAPSHOT_OOXML_MAX_BYTES if suffix in _OOXML_EXTS else _SNAPSHOT_MAX_BYTES)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        raise
    except OSError as err:
        raise BoundaryViolation(f"refusing symlink or unsafe file target: {rel_label!r}") from err
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise BoundaryViolation(f"refusing non-regular or hardlinked file: {rel_label!r}")
        if info.st_size > limit:
            raise BoundaryViolation(f"existing file exceeds safe snapshot size limit ({limit} bytes): {rel_label!r}")
        raw = stream.read(info.st_size + 1)
        if len(raw) != info.st_size:
            raise BoundaryViolation(f"file modified concurrently during snapshot capture: {rel_label!r}")
        return raw, info


def _assert_archive_bytes_clean(filename: str, raw_bytes: bytes) -> None:
    """Full format-aware secret refusal BEFORE persisting any prior file bytes to BlobStore."""
    low = Path(filename).name.lower()
    suffix = Path(low).suffix.lower()
    if suffix in _DISALLOWED_ARCHIVE_EXTS or matches_any(ALWAYS_DENIED_PATHS, low):
        raise BoundaryViolation(f"refusing to archive protected credential filename: {filename!r}")
    if suffix in _RICH_EXTS:
        from daedalus.harness.evidence import assert_source_bytes_clean

        assert_source_bytes_clean(filename, raw_bytes)
        return
    if len(raw_bytes) > _SNAPSHOT_MAX_BYTES:
        raise BoundaryViolation(f"existing file exceeds safe archive scan limit: {filename!r}")
    assert_outbound_clean(raw_bytes.decode("latin-1"), where=f"archive_snapshot_raw:{filename}")
    with suppress(UnicodeDecodeError):
        assert_outbound_clean(raw_bytes.decode("utf-8"), where=f"archive_snapshot_utf8:{filename}")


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
        self._items: list[tuple[str, str, Path, bytes, bytes | None, os.stat_result | None]] = []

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
        prev_bytes: bytes | None = None
        prev_stat: os.stat_result | None = None
        if target.exists() or target.is_symlink():
            prev_bytes, prev_stat = _read_bounded_single_link_bytes(target, rel)
            _assert_archive_bytes_clean(safe_filename, prev_bytes)
            previous_sha = self._blob_batch.put_bytes(prev_bytes, media_type="application/octet-stream").sha256

        raw_sha = self._blob_batch.put_bytes(raw_bytes, media_type=media_type).sha256
        self._items.append((rel, safe_filename, target, raw_bytes, prev_bytes, prev_stat))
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
            for _rel, _name, target, _data, _prev_bytes, prev_stat in self._items:
                validate_storage_path(target, within=self.root)
                if prev_stat is not None:
                    try:
                        cur_st = os.lstat(target)
                    except OSError as err:
                        raise BoundaryViolation(f"existing source target changed before install: {_rel!r}") from err
                    if (
                        not stat.S_ISREG(cur_st.st_mode)
                        or cur_st.st_nlink != 1
                        or cur_st.st_dev != prev_stat.st_dev
                        or cur_st.st_ino != prev_stat.st_ino
                        or cur_st.st_mtime_ns != prev_stat.st_mtime_ns
                        or cur_st.st_size != prev_stat.st_size
                    ):
                        raise BoundaryViolation(f"existing source target changed concurrently before install: {_rel!r}")
                elif target.exists() or target.is_symlink():
                    raise BoundaryViolation(f"unexpected concurrent target appeared before install: {_rel!r}")

            created_sources_dir = not self.sources_dir.exists()
            self.sources_dir.mkdir(parents=True, exist_ok=True)
            staged_temps: list[tuple[Path, Path, bytes | None]] = []
            swapped: list[tuple[Path, bytes | None]] = []
            try:
                for _rel, _name, target, data, prev_bytes, _prev_stat in self._items:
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
                    staged_temps.append((tmp_path, target, prev_bytes))

                self._blob_batch.commit()
                if before_publish is not None:
                    before_publish()
                for tmp_path, target, prior in staged_temps:
                    validate_storage_path(target, within=self.root)
                    os.replace(tmp_path, target)
                    swapped.append((target, prior))
                yield [(rel, target) for rel, _name, target, _data, _prev, _st in self._items]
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
        meta_spec: MetaSpec | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.blob_store = blob_store
        self.writable_globs = writable_globs
        self.readonly_globs = readonly_globs
        self.meta_spec = meta_spec or MetaSpec.default()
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

    def _assert_meta_allowed_for_write(self, rel_path: str) -> None:
        norm = normalize_path(rel_path)
        if not norm:
            raise BoundaryViolation(f"workspace path must not be empty: {rel_path!r}")
        if self.meta_spec.is_protected(norm):
            raise BoundaryViolation(f"path is protected by Meta-Spec and cannot be modified: {norm}")
        if not self.meta_spec.is_agent_writable(norm):
            raise BoundaryViolation(f"path is outside Meta-Spec agent-writable scope: {norm}")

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
        if for_write:
            self._assert_meta_allowed_for_write(normalized)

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
                        or self.meta_spec.is_protected(cur_rel)
                        or self.meta_spec.is_protected(f"{cur_rel}/_")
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
        if for_write:
            self._assert_meta_allowed_for_write(rel_resolved)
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

    def _capture_snapshot(
        self,
        path: Path,
        relative_path: str,
        *,
        preverified_bytes: bytes | None = None,
    ) -> SnapshotRecord:
        snap_id = new_id("snap")
        now = utc_now()
        if preverified_bytes is not None:
            _assert_archive_bytes_clean(path.name, preverified_bytes)
            ref = self.blob_store.put_bytes(preverified_bytes)
            return SnapshotRecord(
                snapshot_id=snap_id,
                relative_path=normalize_path(relative_path),
                existed=True,
                previous_blob_sha256=ref.sha256,
                created_at=now,
            )
        if path.exists() or path.is_symlink():
            prev_bytes, _prev_stat = _read_bounded_single_link_bytes(path, relative_path)
            _assert_archive_bytes_clean(path.name, prev_bytes)
            ref = self.blob_store.put_bytes(prev_bytes)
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
            resolved_rel = normalize_path(path.relative_to(self.root).as_posix())
            snapshot = self._capture_snapshot(path, resolved_rel)
            if path.exists() or path.is_symlink():
                st_cur = os.lstat(path)
                if not stat.S_ISREG(st_cur.st_mode) or st_cur.st_nlink != 1:
                    raise BoundaryViolation(f"refusing to write non-regular or hardlinked target: {relative_path!r}")
            atomic_bytes(path, content.encode("utf-8"))
            return snapshot

    def delete_file(self, relative_path: str) -> SnapshotRecord:
        with workspace_edit_lock:
            path = self.resolve_path(relative_path, for_write=True)
            resolved_rel = normalize_path(path.relative_to(self.root).as_posix())
            snapshot = self._capture_snapshot(path, resolved_rel)
            if path.exists() or path.is_symlink():
                st_cur = os.lstat(path)
                if not stat.S_ISREG(st_cur.st_mode) or st_cur.st_nlink != 1:
                    raise BoundaryViolation(f"refusing to delete non-regular or hardlinked target: {relative_path!r}")
                path.unlink()
            return snapshot

    def rollback_snapshot(self, snapshot: SnapshotRecord) -> None:
        with workspace_edit_lock:
            path = self.resolve_path(snapshot.relative_path, for_write=True)
            if path != self.root / normalize_path(snapshot.relative_path):
                raise BoundaryViolation("snapshot path changed through a symbolic link")
            if path.exists() or path.is_symlink():
                st_cur = os.lstat(path)
                if not stat.S_ISREG(st_cur.st_mode) or st_cur.st_nlink != 1:
                    raise BoundaryViolation(f"refusing to rollback over non-regular or hardlinked target: {snapshot.relative_path!r}")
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
