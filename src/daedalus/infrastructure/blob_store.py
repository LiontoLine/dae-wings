"""Content-addressed deduplicated blob store.

Prevents multi-gigabyte storage bloat caused by writing repeated JSON reports,
identical experiment/tool transcripts, and duplicated workspace snapshots.
Every unique payload is stored at most once under its SHA-256 digest (gzipped
when above the compression threshold) with 0600 permissions and atomic rename.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
import os
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from daedalus.errors import BoundaryViolation
from daedalus.infrastructure.redact import redact, redact_text

#: Payloads larger than this threshold are stored gzip-compressed.
DEFAULT_COMPRESS_THRESHOLD_BYTES = 1024


@dataclass(frozen=True, slots=True)
class BlobRef:
    """Immutable pointer to a single deduplicated payload in the blob store."""

    sha256: str
    media_type: str
    raw_bytes: int
    stored_bytes: int
    compressed: bool
    deduplicated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "media_type": self.media_type,
            "raw_bytes": self.raw_bytes,
            "stored_bytes": self.stored_bytes,
            "compressed": self.compressed,
            "deduplicated": self.deduplicated,
        }


def validate_storage_path(
    path: Path,
    *,
    directory: bool = False,
    within: Path | None = None,
) -> None:
    """Check storage path components for traversal, symlinks, and hardlinks without rejecting OS mount symlinks.

    When `within` is supplied, validates EVERY component strictly beneath `within.resolve()`.
    When `within` is omitted (validating a root directory itself), refuses `..` segments and checks
    the target path itself (never rejecting OS-level prefixes like macOS `/var -> /private/var`).
    """
    raw = Path(path)
    if ".." in raw.parts:
        raise BoundaryViolation("storage path traversal refused")

    def _check_entry(entry: Path, *, expect_dir: bool) -> bool:
        try:
            st = entry.lstat()
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise BoundaryViolation(f"拒绝通过符号链接访问存储路径（symlink refused）：{entry.name!r}")
        if expect_dir:
            if not stat.S_ISDIR(st.st_mode):
                raise BoundaryViolation(f"storage parent is not a directory: {entry.name!r}")
        elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise BoundaryViolation(f"storage file must be regular and unlinked: {entry.name!r}")
        return True

    if within is None:
        _check_entry(raw.absolute(), expect_dir=directory)
        return

    base = Path(within).resolve()
    _check_entry(base, expect_dir=True)
    # Determine relative segments beneath `within` without resolving symlinks inside the tree.
    raw_abs = raw.absolute()
    try:
        rel = raw_abs.relative_to(base)
    except ValueError:
        try:
            rel = raw_abs.relative_to(Path(within).absolute())
        except ValueError:
            raise BoundaryViolation(f"storage path escapes authorized root: {raw.name!r}") from None
    cur = base
    parts = rel.parts
    for idx, part in enumerate(parts):
        cur = cur / part
        is_last = idx == len(parts) - 1
        if not _check_entry(cur, expect_dir=(directory or not is_last)):
            break


def _json_bytes(payload: Any, redact_secrets: bool) -> bytes:
    clean = redact(payload) if redact_secrets else payload
    return json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True, slots=True)
class PendingBlob:
    sha256: str


class BlobBatch:
    """Stage immutable bytes in memory so a rejected batch creates no shards or blobs."""

    def __init__(self, store: ContentAddressedBlobStore) -> None:
        self._store = store
        self._pending: dict[str, tuple[bytes, str]] = {}

    def put_bytes(self, data: bytes, *, media_type: str = "application/octet-stream") -> PendingBlob:
        digest = hashlib.sha256(data).hexdigest()
        if digest not in self._pending:
            self._store.validate_path(digest)
            self._pending[digest] = (data, media_type)
        return PendingBlob(digest)

    def put_json(self, payload: Any, *, redact_secrets: bool = True) -> PendingBlob:
        return self.put_bytes(_json_bytes(payload, redact_secrets), media_type="application/json")

    def commit(self) -> None:
        for data, media_type in self._pending.values():
            self._store.put_bytes(data, media_type=media_type)
        self._pending.clear()


class ContentAddressedBlobStore:
    """Deduplicated on-disk store keyed strictly by SHA-256 content digest."""

    def __init__(
        self,
        root: Path | str,
        *,
        compress_threshold: int = DEFAULT_COMPRESS_THRESHOLD_BYTES,
        on_put: Callable[[BlobRef], None] | None = None,
    ) -> None:
        raw_root = Path(root)
        validate_storage_path(raw_root, directory=True)
        self.root = raw_root.resolve()
        self.compress_threshold = max(0, int(compress_threshold))
        self._on_put = on_put
        self._lock = threading.RLock()
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(self.root, 0o700)

    def _blob_paths(self, digest: str) -> tuple[Path, Path]:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid sha256 blob digest: {digest!r}")
        shard = self.root / digest[:2]
        return shard / f"{digest}.raw", shard / f"{digest}.gz"

    def batch(self) -> BlobBatch:
        return BlobBatch(self)

    def validate_path(self, digest: str) -> None:
        for path in self._blob_paths(digest):
            validate_storage_path(path, within=self.root)

    def _existing_path(self, digest: str) -> tuple[Path | None, bool]:
        self.validate_path(digest)
        raw_path, gz_path = self._blob_paths(digest)
        if gz_path.is_file():
            return gz_path, True
        if raw_path.is_file():
            return raw_path, False
        return None, False

    def put_bytes(self, data: bytes, *, media_type: str = "application/octet-stream") -> BlobRef:
        digest = hashlib.sha256(data).hexdigest()
        with self._lock:
            existing, is_gz = self._existing_path(digest)
            if existing is not None:
                ref = BlobRef(
                    sha256=digest,
                    media_type=media_type,
                    raw_bytes=len(data),
                    stored_bytes=existing.stat().st_size,
                    compressed=is_gz,
                    deduplicated=True,
                )
            else:
                raw_path, gz_path = self._blob_paths(digest)
                raw_path.parent.mkdir(parents=True, exist_ok=True)

                compressed = False
                payload = data
                target = raw_path
                if len(data) >= self.compress_threshold:
                    candidate = gzip.compress(data, compresslevel=6, mtime=0)
                    if len(candidate) < len(data):
                        payload = candidate
                        compressed = True
                        target = gz_path

                fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".blob-", suffix=".tmp")
                tmp_path = Path(tmp_name)
                try:
                    if os.name == "posix":
                        with contextlib.suppress(OSError):
                            os.chmod(tmp_path, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(payload)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(tmp_path, target)
                except BaseException:
                    tmp_path.unlink(missing_ok=True)
                    raise

                ref = BlobRef(
                    sha256=digest,
                    media_type=media_type,
                    raw_bytes=len(data),
                    stored_bytes=len(payload),
                    compressed=compressed,
                    deduplicated=False,
                )
        if self._on_put is not None:
            with contextlib.suppress(Exception):
                self._on_put(ref)
        return ref

    def put_text(
        self,
        text: str,
        *,
        media_type: str = "text/plain; charset=utf-8",
        redact_secrets: bool = True,
    ) -> BlobRef:
        clean = redact_text(text) if redact_secrets else text
        return self.put_bytes(clean.encode("utf-8"), media_type=media_type)

    def put_json(
        self,
        payload: Any,
        *,
        redact_secrets: bool = True,
    ) -> BlobRef:
        return self.put_bytes(_json_bytes(payload, redact_secrets), media_type="application/json")

    def get_bytes(self, digest: str) -> bytes:
        path, is_gz = self._existing_path(digest)
        if path is None:
            raise FileNotFoundError(f"blob not found: {digest}")
        raw = path.read_bytes()
        data = gzip.decompress(raw) if is_gz else raw
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise ValueError(f"blob digest mismatch: expected {digest}, got {actual}")
        return data

    def get_text(self, digest: str) -> str:
        return self.get_bytes(digest).decode("utf-8")

    def get_json(self, digest: str) -> Any:
        return json.loads(self.get_text(digest))

    def exists(self, digest: str) -> bool:
        path, _ = self._existing_path(digest)
        return path is not None

    def list_digests(self) -> list[str]:
        digests: set[str] = set()
        for path in self.root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix in {".raw", ".gz"} and len(path.stem) == 64:
                digests.add(path.stem)
        return sorted(digests)

    def total_stored_bytes(self) -> int:
        total = 0
        for path in self.root.rglob("*"):
            if path.is_file() and path.suffix in {".raw", ".gz"}:
                total += path.stat().st_size
        return total

    def prune_unreferenced(
        self,
        referenced_digests: Iterable[str],
        *,
        min_age_sec: float = 0.0,
    ) -> dict[str, int]:
        """Remove blobs no longer referenced by any live session, outbox, event, or snapshot."""
        keep = {str(d).strip().lower() for d in referenced_digests if str(d).strip()}
        age_guard = max(0.0, float(min_age_sec))
        now_ts = time.time()
        removed_files = 0
        reclaimed_bytes = 0
        with self._lock:
            for path in list(self.root.rglob("*")):
                if not path.is_file() or path.suffix not in {".raw", ".gz"}:
                    continue
                if path.stem.lower() in keep:
                    continue
                try:
                    st = path.stat()
                except OSError:
                    continue
                if age_guard > 0.0 and (now_ts - st.st_mtime) < age_guard:
                    continue
                size = st.st_size
                path.unlink(missing_ok=True)
                removed_files += 1
                reclaimed_bytes += size
            for shard in list(self.root.iterdir()):
                if shard.is_dir():
                    with contextlib.suppress(OSError):
                        if not any(shard.iterdir()):
                            shard.rmdir()
        return {"removed_files": removed_files, "reclaimed_bytes": reclaimed_bytes}
