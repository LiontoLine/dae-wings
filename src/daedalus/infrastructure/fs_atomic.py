"""Low-level atomic JSON persistence, workspace writer lock, and revocation tombstones.

Lives in `infrastructure/` so both `application/`, `harness/`, and `service/` can share
these primitives without introducing cross-layer circular imports.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import IO, Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError


class TombstoneError(DaedalusError):
    """Raised in strict mode when `.service/revoked_devices.json` is unreadable or corrupted."""

    code = "revocation_tombstone_error"


@contextmanager
def _atomic_output(path: Path, *, binary: bool) -> Iterator[IO[Any]]:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + new_id("write"))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            with suppress(OSError):
                os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb" if binary else "w", encoding=None if binary else "utf-8") as output:
            yield output
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def atomic_json(path: Path, value: Any) -> None:
    """Atomically write JSON with owner-only 0600 permissions (POSIX) and fsync."""
    with _atomic_output(path, binary=False) as output:
        json.dump(value, output, ensure_ascii=False, allow_nan=False)


def atomic_bytes(path: Path, data: bytes) -> None:
    """Atomically replace a file without decoding or translating newlines."""
    with _atomic_output(path, binary=True) as output:
        output.write(data)


def load_revoked_device_tombstones(
    workspace_root: Path,
    *,
    strict: bool = False,
) -> tuple[set[str], set[str]]:
    """Single source of truth for reading `.service/revoked_devices.json` tombstones."""
    path = Path(workspace_root) / ".service" / "revoked_devices.json"
    if path.parent.is_symlink() or path.is_symlink():
        if strict:
            raise TombstoneError("设备撤销记录路径不能是符号链接")
        return set(), set()
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return set(), set()
    except OSError as error:
        if strict:
            raise TombstoneError("无法安全读取设备撤销记录") from error
        return set(), set()
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            if strict:
                raise TombstoneError("设备撤销记录必须为普通文件")
            return set(), set()
        if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            if strict:
                raise TombstoneError("设备撤销记录权限必须为当前用户 0600")
            return set(), set()
        with os.fdopen(fd, "r", encoding="utf-8") as source:
            fd = -1
            data = json.loads(source.read(262_144) or "[]")
        if not isinstance(data, list):
            if strict:
                raise TombstoneError("设备撤销记录格式无效：根节点必须为 JSON 数组")
            return set(), set()
        rev_ids: set[str] = set()
        rev_shas: set[str] = set()
        for record in data:
            if not isinstance(record, dict):
                if strict:
                    raise TombstoneError("设备撤销记录格式无效：数组元素必须为对象")
                continue
            dev_id = str(record.get("device_id") or "").strip()
            tok_sha = str(record.get("token_sha256") or "").strip()
            if dev_id:
                rev_ids.add(dev_id)
            if tok_sha:
                rev_shas.add(tok_sha)
        return rev_ids, rev_shas
    except (ValueError, TypeError) as error:
        if strict:
            raise TombstoneError("设备撤销记录格式无效") from error
        return set(), set()
    finally:
        if fd >= 0:
            os.close(fd)


class WorkspaceWriterLock:
    """Cross-platform non-blocking advisory OS lock establishing single-writer ownership per workspace."""

    def __init__(self, lock_path: Path, *, instance_id: str) -> None:
        self.lock_path = lock_path
        self.instance_id = instance_id
        self._fp: Any | None = None
        self.acquired = False
        self._pid = 0

    def owns_lock(self) -> bool:
        """A forked descriptor or a replaced lock file does not confer ownership."""
        fp = self._fp
        if not self.acquired or self._pid != os.getpid() or fp is None:
            return False
        try:
            return os.path.samestat(os.fstat(fp.fileno()), self.lock_path.lstat())
        except (OSError, ValueError):
            return False

    def try_acquire(self) -> bool:
        if self.acquired:
            return self.owns_lock()
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fp = self.lock_path.open("a+", encoding="utf-8")
        try:
            if sys.platform == "win32":
                import msvcrt

                fp.seek(0)
                msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fp.close()
            return False
        self._fp = fp
        self._pid = os.getpid()
        self.acquired = True
        with suppress(OSError):
            fp.seek(0)
            fp.truncate()
            fp.write(
                json.dumps(
                    {
                        "instance_id": self.instance_id,
                        "pid": os.getpid(),
                        "started_at": utc_now(),
                    },
                    ensure_ascii=False,
                )
            )
            fp.flush()
        return True

    def release(self) -> None:
        fp = self._fp
        self._fp = None
        was_acquired = self.acquired
        self.acquired = False
        if fp is None:
            return
        try:
            if was_acquired and self._pid == os.getpid():
                with suppress(OSError):
                    if sys.platform == "win32":
                        import msvcrt

                        fp.seek(0)
                        msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        finally:
            with suppress(OSError):
                fp.close()

    def __del__(self) -> None:
        self.release()


_WorkspaceWriterLock = WorkspaceWriterLock
