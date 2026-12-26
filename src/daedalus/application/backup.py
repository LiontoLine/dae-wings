"""Backup and restore (Spec §28: Backup / Restore, Database Recovery).

The event store is the authority, so a backup that does not prove the copy *is* the
original is not a backup. Every snapshot is therefore verified before it is reported as
successful:

* the SQLite backup API is used rather than a file copy, so a live WAL database is copied
  consistently;
* the copy is re-opened and `PRAGMA integrity_check` must return `ok`;
* every aggregate's event sequence is checked for gaps in the copy;
* the copied event count and schema version must match the source.

Restore refuses to overwrite a workspace that already has a database unless `force=True`,
and it moves the existing database aside rather than deleting it — the same "never delete
history" rule that governs everything else.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from daedalus.application.observability import get_logger
from daedalus.config import WorkspaceSettings
from daedalus.domain.ids import new_id
from daedalus.errors import BoundaryViolation, DaedalusError
from daedalus.infrastructure.fs_atomic import (
    TombstoneError,
    WorkspaceWriterLock,
    atomic_json,
    load_revoked_device_tombstones,
)
from daedalus.infrastructure.store import EventStore
from daedalus.infrastructure.store.schema import SCHEMA_VERSION
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any

logger = get_logger("backup")

COMPANION_SQLITE_DATABASES: tuple[tuple[str, str], ...] = (
    ("mobile_db", "mobile/mobile.db"),
    ("radar_db", "radar/radar.db"),
)
_SOURCE_INDEX_REL = ".service/source_index.db"
_INDEX_SUFFIXES = ("", "-wal", "-shm", "-journal")
REBUILDABLE_INDEX_DATABASES: tuple[str, ...] = (
    _SOURCE_INDEX_REL,
    f"dots_missions/*/{_SOURCE_INDEX_REL}",
    f"<missions.workspace_root>/{_SOURCE_INDEX_REL}",
)
_FTS5_VIRTUAL_TABLE_RE = re.compile(r"\bCREATE\s+VIRTUAL\s+TABLE\b.*\bUSING\s+fts5\b", re.IGNORECASE | re.DOTALL)
_FTS5_SHADOW_SUFFIXES: tuple[str, ...] = ("data", "idx", "content", "docsize", "config")
_SERVICE_JSON_COMPANIONS: tuple[tuple[str, str, type], ...] = (
    ("webhook_secrets", ".service/webhook_secrets.json", dict),
    ("connectors", ".service/connectors.json", list),
    ("mcp_servers", ".service/mcp_servers.json", list),
    ("recipes", ".service/recipes.json", list),
    ("personas", ".service/personas.json", list),
)
_COMPANION_DIR_SPECS: tuple[tuple[str, str], ...] = (
    ("blobs", "blobs"),
    ("dots_pending", ".dots_pending"),
    ("dots_snapshots", ".dots_snapshots"),
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_COMPANION_SPECS: dict[str, tuple[str, str]] = {
    **{key: (rel, "sqlite") for key, rel in COMPANION_SQLITE_DATABASES},
    "mobile_devices": (".service/mobile_devices.json", "json_list"),
    **{key: (rel, "json_dict" if exp_t is dict else "json_list") for key, rel, exp_t in _SERVICE_JSON_COMPANIONS},
    **{key: (rel, "dir") for key, rel in _COMPANION_DIR_SPECS},
}


class BackupError(DaedalusError):
    code = "backup_error"


def validate_source_index_path(workspace_root: Path, *, db_path: Path | None = None) -> Path:
    """Validate the cache and every path SQLite can open alongside it, before mkdir/connect."""
    raw_root = Path(workspace_root)
    if ".." in raw_root.parts:
        raise BoundaryViolation(f"refusing traversal in source index root: {workspace_root}")
    try:
        root_st = raw_root.lstat()
    except FileNotFoundError:
        root_st = None
    if root_st is not None:
        if stat.S_ISLNK(root_st.st_mode):
            raise BoundaryViolation(f"refusing symlinked source index root: {workspace_root}")
        if not stat.S_ISDIR(root_st.st_mode):
            raise BoundaryViolation(f"not a source index directory: {workspace_root}")
    root = raw_root.resolve()

    if db_path is None:
        db = root / _SOURCE_INDEX_REL
        check_rel_parts = Path(_SOURCE_INDEX_REL).parts
        cur = root
        for idx, part in enumerate(check_rel_parts):
            cur = cur / part
            is_last = idx == len(check_rel_parts) - 1
            try:
                st = cur.lstat()
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st.st_mode):
                raise BoundaryViolation(f"refusing linked source index path: {cur}")
            if not is_last and not stat.S_ISDIR(st.st_mode):
                raise BoundaryViolation(f"not a source index directory: {cur}")
    else:
        raw_db = Path(db_path)
        if ".." in raw_db.parts:
            raise BoundaryViolation(f"refusing traversal in source index path: {db_path}")
        try:
            parent_st = raw_db.parent.lstat()
        except FileNotFoundError:
            parent_st = None
        if parent_st is not None and (stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode)):
            raise BoundaryViolation(f"refusing linked or invalid source index directory: {raw_db.parent}")
        db = raw_db.parent.resolve() / raw_db.name
        if db.is_relative_to(root):
            cur = root
            for part in db.relative_to(root).parts[:-1]:
                cur = cur / part
                try:
                    st = cur.lstat()
                except FileNotFoundError:
                    break
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise BoundaryViolation(f"refusing linked source index directory: {cur}")
            relative = db.relative_to(root)
        else:
            relative = db.relative_to(db.anchor)
        if matches_any(ALWAYS_DENIED_PATHS, relative.as_posix(), case_sensitive=False):
            raise BoundaryViolation("source index path denied by platform policy")

    for suffix in _INDEX_SUFFIXES:
        path = db.with_name(db.name + suffix)
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise BoundaryViolation(f"refusing linked or non-regular source index file: {path}")
    return db


def _mission_index_roots(database: Path, *, allow_corrupt: bool = False) -> set[Path]:
    """Old event stores may predate missions or explicit workspace selection."""
    if not database.is_file():
        return set()
    try:
        with contextlib.closing(sqlite3.connect(database.absolute().as_uri() + "?mode=ro", uri=True)) as conn:
            if not any(row[1] == "workspace_root" for row in conn.execute("PRAGMA table_info(missions)")):
                return set()
            return {
                Path(path)
                for (path,) in conn.execute("SELECT DISTINCT workspace_root FROM missions WHERE workspace_root != ''")
                if Path(path).is_absolute() and Path(path).parent != Path(path)
            }
    except sqlite3.DatabaseError as err:
        if allow_corrupt:
            logger.warning("skipping unreadable live database %s during index invalidation: %s", database, err)
            return set()
        raise


def _invalidate_source_indexes(root: Path, *, staged_db: Path | None = None) -> None:
    """Discard derived caches, never restore them alongside a different BlobStore generation.

    Invalidate *before* swapping even the first file. These are not rollback entries:
    a rolled-back generation also needs to rediscover its live external documents.
    """
    root = root.absolute()
    try:
        owned = {root}
        missions = root / "dots_missions"
        if missions.is_symlink():
            raise BoundaryViolation("refusing linked dots_missions directory")
        if missions.is_dir():
            owned.update(p for p in missions.iterdir() if not p.is_symlink() and p.is_dir())
        external = _mission_index_roots(root / "daedalus.db", allow_corrupt=True)
        if staged_db is not None:
            external.update(_mission_index_roots(staged_db, allow_corrupt=False))
        for directory in sorted(owned | external):
            db = validate_source_index_path(directory)
            if directory not in owned:
                # A historical workspace path is not authority to delete an unrelated
                # same-named file. Check ownership without creating SQLite sidecars.
                if not db.is_file():
                    continue
                try:
                    with contextlib.closing(sqlite3.connect(db.as_uri() + "?immutable=1", uri=True)) as conn:
                        if not conn.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='source_index_files'"
                        ).fetchone():
                            logger.warning(
                                "skipping external source index %s whose ownership could not be confirmed; "
                                "file preserved untouched and automatic index rebuild is not guaranteed",
                                db,
                            )
                            continue
                except sqlite3.DatabaseError as db_err:
                    logger.warning(
                        "skipping unreadable/corrupted external source index %s (%s); "
                        "file preserved untouched and automatic index rebuild is not guaranteed",
                        db,
                        db_err,
                    )
                    continue
            for suffix in _INDEX_SUFFIXES:
                db.with_name(db.name + suffix).unlink(missing_ok=True)
    except (OSError, sqlite3.Error, BoundaryViolation) as err:
        raise BackupError(f"cannot safely invalidate source indexes: {err}", path=str(root)) from err


def _chmod_private(path: Path, mode: int = 0o600) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            path.chmod(mode)


@dataclass(frozen=True, slots=True)
class BackupResult:
    path: str
    database: str
    bytes: int
    events: int
    schema_version: int
    integrity: str
    sequence_ok: bool
    verified: bool
    manifest: str = ""
    reused: bool = False
    pruned_backups: int = 0

    def describe(self) -> dict[str, object]:
        return {
            "path": self.path,
            "database": self.database,
            "bytes": self.bytes,
            "events": self.events,
            "schema_version": self.schema_version,
            "integrity": self.integrity,
            "sequence_ok": self.sequence_ok,
            "verified": self.verified,
            "manifest": self.manifest,
            "reused": self.reused,
            "pruned_backups": self.pruned_backups,
        }


@dataclass(frozen=True, slots=True)
class RestoreResult:
    restored_from: str
    database: str
    previous_moved_to: str
    events: int
    integrity: str
    verified: bool

    def describe(self) -> dict[str, object]:
        return {
            "restored_from": self.restored_from,
            "database": self.database,
            "previous_moved_to": self.previous_moved_to,
            "events": self.events,
            "integrity": self.integrity,
            "verified": self.verified,
        }


@dataclass
class _Verification:
    integrity: str = ""
    events: int = 0
    last_event_id: str = ""
    schema_version: int = 0
    sequence_ok: bool = True
    broken_aggregates: list[str] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return self.integrity == "ok" and self.sequence_ok


def _verify(path: Path) -> _Verification:
    """Open a database read-only and prove it is internally consistent.

    A file that is not a database at all is reported as unverified rather than raising:
    the caller's job is to refuse it, and a crash would tell the operator less than a
    verification result would.
    """
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
    except sqlite3.Error as error:
        return _Verification(integrity=f"unreadable: {error}", sequence_ok=False)
    try:
        integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        last_row = connection.execute("SELECT event_id FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
        last_event_id = str(last_row["event_id"]) if last_row else ""
        broken: list[str] = []
        for row in connection.execute(
            """
            SELECT aggregate_id, COUNT(*) AS n, MIN(sequence) AS lo, MAX(sequence) AS hi
            FROM events GROUP BY aggregate_id
            """
        ):
            if int(row["lo"]) != 1 or int(row["hi"]) != int(row["n"]):
                broken.append(str(row["aggregate_id"]))
        return _Verification(
            integrity=integrity,
            events=events,
            last_event_id=last_event_id,
            schema_version=version,
            sequence_ok=not broken,
            broken_aggregates=broken,
        )
    except sqlite3.DatabaseError as error:
        return _Verification(integrity=f"not a database: {error}", sequence_ok=False)
    finally:
        connection.close()


def _canonical_sql_cell(value: object) -> object:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    return value


def _quote_sql_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sqlite_tables_fingerprint(
    connection: sqlite3.Connection,
    tables: tuple[str, ...] | None = None,
    *,
    exclude: tuple[str, ...] = (),
) -> list[str]:
    """Deterministically hash row contents across managed tables so any insert/update/delete is detected.

    FTS5 internal shadow tables (`<vtab>_{data,idx,content,docsize,config}`) are excluded
    because their binary segment layout is non-deterministic across rebuilds; logical rows
    of FTS5 virtual tables are fingerprinted by `rowid` when FTS5 is available.
    """
    table_sql: dict[str, str] = {
        str(r[0]): str(r[1] or "")
        for r in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    }
    present = set(table_sql)
    fts5_virtual_tables = {
        name for name, sql in table_sql.items() if _FTS5_VIRTUAL_TABLE_RE.search(sql) is not None
    }
    fts5_shadow_tables = {
        f"{vtab}_{suffix}" for vtab in fts5_virtual_tables for suffix in _FTS5_SHADOW_SUFFIXES
    }
    excluded = set(exclude) | fts5_shadow_tables
    target_tables = (
        tuple(t for t in tables if t not in excluded)
        if tables is not None
        else tuple(sorted(present - excluded))
    )
    parts: list[str] = []
    for tbl in target_tables:
        if tbl not in present:
            continue
        try:
            quoted_tbl = _quote_sql_ident(tbl)
            if tbl in fts5_virtual_tables:
                hasher = hashlib.sha256()
                hasher.update(b"fts5:rowid\n")
                count = 0
                for row in connection.execute(f"SELECT rowid, * FROM {quoted_tbl} ORDER BY rowid"):
                    count += 1
                    encoded = json.dumps(
                        [_canonical_sql_cell(cell) for cell in row],
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    hasher.update(encoded.encode("utf-8"))
                    hasher.update(b"\n")
                parts.append(f"{tbl}:{count}:{hasher.hexdigest()[:16]}")
                continue
            info_rows = connection.execute(f"PRAGMA table_info({quoted_tbl})").fetchall()
            col_names = [str(r[1]) for r in info_rows]
            pk_cols = [str(r[1]) for r in sorted((r for r in info_rows if int(r[5]) > 0), key=lambda r: int(r[5]))]
            order_by = ", ".join(_quote_sql_ident(col) for col in pk_cols) if pk_cols else "rowid"
            hasher = hashlib.sha256()
            hasher.update(",".join(col_names).encode("utf-8"))
            hasher.update(b"\n")
            count = 0
            for row in connection.execute(f"SELECT * FROM {quoted_tbl} ORDER BY {order_by}"):
                count += 1
                encoded = json.dumps(
                    [_canonical_sql_cell(cell) for cell in row],
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                hasher.update(encoded.encode("utf-8"))
                hasher.update(b"\n")
            parts.append(f"{tbl}:{count}:{hasher.hexdigest()[:16]}")
        except sqlite3.DatabaseError as err:
            if tbl in fts5_virtual_tables and "no such module" in str(err).lower():
                parts.append(f"{tbl}:fts5_unavailable")
            else:
                parts.append(f"{tbl}:unreadable")
    return parts


def _source_state(workspace: WorkspaceSettings) -> tuple[int, str, int, str]:
    """Return `(event_count, last_event_id, schema_version, state_fingerprint)` of the live workspace."""
    path = workspace.database_path
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA busy_timeout = 5000")
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        last_row = connection.execute("SELECT event_id FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
        last_id = str(last_row["event_id"]) if last_row else ""
        # Deterministically digest all managed non-event tables (including all 8 Schema v9
        # harness tables) so skip_if_unchanged detects every insert, in-place update, and delete.
        extra_parts = _sqlite_tables_fingerprint(connection, exclude=("events",))
    finally:
        connection.close()
    root = workspace.root_path
    for _, rel in COMPANION_SQLITE_DATABASES:
        fp = root / rel
        if fp.is_file():
            try:
                comp_conn = sqlite3.connect(f"file:{fp}?mode=ro", uri=True, timeout=5.0)
                try:
                    comp_conn.execute("PRAGMA busy_timeout = 5000")
                    comp_parts = _sqlite_tables_fingerprint(comp_conn)
                    extra_parts.append(f"{rel}:" + ";".join(comp_parts))
                finally:
                    comp_conn.close()
            except sqlite3.Error:
                st = fp.stat()
                extra_parts.append(f"{rel}:{st.st_size}:{st.st_mtime_ns}")
    for svc_rel in (
        ".service/mobile_devices.json",
        *(rel for _, rel, _ in _SERVICE_JSON_COMPANIONS),
    ):
        svc_fp = root / svc_rel
        if svc_fp.is_file():
            extra_parts.append(f"{svc_rel}:{_sha256_file(svc_fp)[:16]}")
    blobs_dir = root / "blobs"
    if blobs_dir.is_dir():
        blob_hasher = hashlib.sha256()
        blob_count = 0
        for p in sorted(blobs_dir.rglob("*")):
            if p.is_file() and not p.is_symlink():
                blob_count += 1
                blob_hasher.update(f"{p.relative_to(blobs_dir).as_posix()}:{p.stat().st_size}\n".encode())
        extra_parts.append(f"blobs:{blob_count}:{blob_hasher.hexdigest()[:16]}")
    for label, dirname in (("pending", ".dots_pending"), ("snapshots", ".dots_snapshots")):
        sub_dir = root / dirname
        if sub_dir.is_dir():
            sub_hasher = hashlib.sha256()
            sub_count = 0
            for p in sorted(sub_dir.iterdir()):
                if p.is_file() and not p.is_symlink():
                    sub_count += 1
                    sub_hasher.update(f"{p.name}:{_sha256_file(p)}\n".encode())
            extra_parts.append(f"{label}:{sub_count}:{sub_hasher.hexdigest()[:16]}")
    fingerprint = "|".join(extra_parts)
    return events, last_id, version, fingerprint


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_no_symlink_components(base: Path, rel_posix: str, *, expect_dir: bool = False) -> Path:
    """Verify every path component beneath `base` exists without symlinks and has the expected file type."""
    if not rel_posix or "\x00" in rel_posix or rel_posix.startswith("/") or "\\" in rel_posix:
        raise BackupError(f"companion snapshot path is invalid: {rel_posix!r}", path=str(base))
    parts = rel_posix.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise BackupError(f"companion snapshot path contains traversal: {rel_posix!r}", path=str(base))
    cur = base
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError as err:
            raise FileNotFoundError(str(cur)) from err
        except OSError as err:
            raise BackupError(f"companion snapshot path is unreadable: {cur}", path=str(cur)) from err
        if stat.S_ISLNK(st.st_mode):
            raise BackupError(f"companion snapshot contains forbidden symlink: {cur}", path=str(cur))
        is_last = idx == len(parts) - 1
        if not is_last or expect_dir:
            if not stat.S_ISDIR(st.st_mode):
                raise BackupError(f"companion snapshot expected directory at {cur}", path=str(cur))
        elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise BackupError(f"companion snapshot contains linked or non-regular file: {cur}", path=str(cur))
    return cur


def _raise_companion_walk_error(error: OSError) -> None:
    raise BackupError(f"cannot enumerate companion snapshot: {error}", path=str(error.filename)) from error


def _tree_checksums(root_dir: Path, *, copy_to: Path | None = None) -> dict[str, str]:
    """Hash exactly the regular files in the manifest, optionally snapshotting them first."""
    try:
        root_st = os.lstat(root_dir)
    except OSError as err:
        raise BackupError(f"companion snapshot directory is unreadable: {root_dir}", path=str(root_dir)) from err
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise BackupError(f"companion snapshot directory must be a non-symlink directory: {root_dir}", path=str(root_dir))
    if copy_to is not None:
        copy_to.mkdir(parents=True, exist_ok=True)
    checksums: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_dir, onerror=_raise_companion_walk_error, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        rel_dir = cur.relative_to(root_dir)
        # Only the root and ancestors of declared files belong in a snapshot.
        if copy_to is not None and filenames and cur != root_dir:
            (copy_to / rel_dir).mkdir(parents=True, exist_ok=True)
        for dname in dirnames:
            dp = cur / dname
            st = os.lstat(dp)
            if stat.S_ISLNK(st.st_mode):
                raise BackupError(f"companion snapshot contains forbidden symlink directory: {dp}", path=str(dp))
            if not stat.S_ISDIR(st.st_mode):
                raise BackupError(f"companion snapshot contains non-directory entry: {dp}", path=str(dp))
        for fname in filenames:
            fp = cur / fname
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                raise BackupError(f"companion snapshot contains forbidden symlink file: {fp}", path=str(fp))
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise BackupError(f"companion snapshot contains linked or non-regular file: {fp}", path=str(fp))
            rel = (rel_dir / fname).as_posix()
            if "\\" in rel:
                raise BackupError(f"invalid companion path: {rel}", path=str(fp))
            if copy_to is not None:
                dst = copy_to / rel
                shutil.copy2(fp, dst)
                fp = dst
            checksums[rel] = _sha256_file(fp)
    return checksums


def _sqlite_backup_and_check(src_path: Path, dst_path: Path) -> str:
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(src_path), timeout=5.0)
    try:
        src.execute("PRAGMA busy_timeout = 5000")
        dst = sqlite3.connect(str(dst_path), timeout=5.0)
        try:
            dst.execute("PRAGMA busy_timeout = 5000")
            src.backup(dst)
            # Clear WAL mode on the standalone snapshot copy so read-only verification never creates `-shm`/`-wal` sidecars.
            dst.execute("PRAGMA journal_mode = DELETE")
        finally:
            dst.close()
    finally:
        src.close()
    for suffix in ("-wal", "-shm"):
        dst_path.with_name(dst_path.name + suffix).unlink(missing_ok=True)
    _chmod_private(dst_path, 0o600)
    check_conn = sqlite3.connect(dst_path.resolve().as_uri() + "?immutable=1", uri=True, timeout=5.0)
    try:
        check_conn.execute("PRAGMA busy_timeout = 5000")
        return str(check_conn.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        check_conn.close()


def _snapshot_companions(workspace: WorkspaceSettings, target_dir: Path) -> dict[str, object]:
    """Snapshot companion WAL SQLite stores, `.service/*.json`, `blobs/`, and `.dots_pending/` with SHA-256 digests."""
    root = workspace.root_path
    comp_root = target_dir / "companions"
    recorded: dict[str, object] = {}
    for key, rel in COMPANION_SQLITE_DATABASES:
        src = root / rel
        if src.is_file():
            dst = comp_root / rel
            integrity = _sqlite_backup_and_check(src, dst)
            if integrity != "ok":
                raise BackupError(f"companion database {rel} failed integrity_check: {integrity}", path=str(dst))
            entry: dict[str, object] = {
                "rel": rel,
                "integrity": integrity,
                "bytes": dst.stat().st_size,
                "sha256": _sha256_file(dst),
            }
            recorded[key] = entry
    dev_file = root / ".service" / "mobile_devices.json"
    if dev_file.is_file():
        try:
            parsed_dev = json.loads(dev_file.read_text(encoding="utf-8") or "[]")
            if not isinstance(parsed_dev, list):
                raise ValueError("mobile_devices.json must be a JSON list")
        except (OSError, ValueError) as err:
            raise BackupError(f"mobile_devices.json is corrupted and cannot be backed up: {err}", path=str(dev_file)) from err
        dst = comp_root / ".service" / "mobile_devices.json"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dev_file, dst)
        _chmod_private(dst, 0o600)
        recorded["mobile_devices"] = {"rel": ".service/mobile_devices.json", "bytes": dst.stat().st_size, "sha256": _sha256_file(dst)}
    for key, rel, expected_type in _SERVICE_JSON_COMPANIONS:
        svc_file = root / rel
        if svc_file.is_file():
            try:
                parsed_svc = json.loads(svc_file.read_text(encoding="utf-8") or ("{}" if expected_type is dict else "[]"))
                if not isinstance(parsed_svc, expected_type):
                    raise ValueError(f"{rel} must be a JSON {expected_type.__name__}")
            except (OSError, ValueError) as err:
                raise BackupError(f"{rel} is corrupted and cannot be backed up: {err}", path=str(svc_file)) from err
            dst_svc = comp_root / rel
            dst_svc.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(svc_file, dst_svc)
            _chmod_private(dst_svc, 0o600)
            recorded[key] = {"rel": rel, "bytes": dst_svc.stat().st_size, "sha256": _sha256_file(dst_svc)}
    for key, rel in _COMPANION_DIR_SPECS:
        dir_src = root / rel
        if dir_src.exists() or dir_src.is_symlink():
            dir_dst = comp_root / rel
            checksums = _tree_checksums(dir_src, copy_to=dir_dst)
            recorded[key] = {"rel": rel, "files": len(checksums), "checksums": checksums}
    return recorded


def _verify_companions(snapshot_dir: Path) -> dict[str, dict[str, object]] | None:
    """Return the verified install plan. Only legacy DB-only backups return None."""
    if snapshot_dir.is_symlink():
        raise BackupError(f"backup snapshot directory must not be a symlink: {snapshot_dir}", path=str(snapshot_dir))
    comp_root = snapshot_dir / "companions"
    manifest_file = snapshot_dir / "manifest.json"
    if manifest_file.is_symlink():
        raise BackupError(f"backup manifest must not be a symlink: {manifest_file}", path=str(manifest_file))
    if comp_root.is_symlink():
        raise BackupError(f"companion snapshot directory must not be a symlink: {comp_root}", path=str(comp_root))

    declared: dict[str, object] | None = None
    if manifest_file.exists():
        _assert_no_symlink_components(snapshot_dir, "manifest.json")
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("manifest root must be a JSON object")
            if "companions" in manifest:
                if not isinstance(manifest["companions"], dict):
                    raise ValueError("manifest 'companions' must be a JSON object")
                declared = manifest["companions"]
        except (OSError, ValueError) as err:
            raise BackupError(f"backup manifest is unreadable: {err}", path=str(manifest_file)) from err

    if comp_root.exists() and not comp_root.is_dir():
        raise BackupError(f"companion snapshot path is not a directory: {comp_root}", path=str(comp_root))
    if declared is None:
        if comp_root.exists():
            raise BackupError(
                "companion snapshot directory exists without a manifest 'companions' section",
                path=str(manifest_file),
            )
        return None

    verified_plan: dict[str, dict[str, object]] = {}
    allowed_files_under_comp: set[str] = set()
    allowed_dirs_under_comp: set[str] = set()

    def _register_parent_dirs(rel_posix: str) -> None:
        parts = rel_posix.split("/")[:-1]
        for idx in range(len(parts)):
            allowed_dirs_under_comp.add("/".join(parts[: idx + 1]))

    for key, meta in declared.items():
        if key not in _ALLOWED_COMPANION_SPECS:
            raise BackupError(
                f"companion snapshot manifest declares unsupported companion key {key!r}",
                path=str(manifest_file),
            )
        if not isinstance(meta, dict):
            raise BackupError(
                f"companion snapshot manifest entry {key!r} must be a JSON object",
                path=str(manifest_file),
            )
        canonical_rel, kind = _ALLOWED_COMPANION_SPECS[key]
        rel = meta.get("rel")
        if rel != canonical_rel:
            raise BackupError(
                f"companion snapshot manifest entry {key!r} has invalid path {rel!r} (expected {canonical_rel!r})",
                path=str(manifest_file),
            )

        if kind == "dir":
            try:
                expected = _assert_no_symlink_components(comp_root, rel, expect_dir=True)
            except FileNotFoundError:
                raise BackupError(
                    f"backup companion {key!r} declared in manifest is missing",
                    path=str(comp_root / rel),
                ) from None
            actual_checksums = _tree_checksums(expected)
            if key == "dots_pending":
                for sub_rel in actual_checksums:
                    if sub_rel.endswith(".json"):
                        try:
                            parsed = json.loads((expected / sub_rel).read_text(encoding="utf-8"))
                            if not isinstance(parsed, dict):
                                raise ValueError("pending envelope must be a JSON object")
                        except (OSError, ValueError) as err:
                            raise BackupError(
                                f"backup companion 'dots_pending' file {sub_rel!r} is corrupted JSON: {err}",
                                path=str(expected / sub_rel),
                            ) from err
            declared_checksums = meta.get("checksums")
            if not isinstance(declared_checksums, dict):
                raise BackupError(
                    f"companion snapshot {key!r} manifest is missing required 'checksums' map",
                    path=str(manifest_file),
                )
            raw_files_count = meta.get("files")
            if type(raw_files_count) is not int or raw_files_count < 0:
                raise BackupError(
                    f"companion snapshot {key!r} manifest has invalid 'files' count",
                    path=str(manifest_file),
                )
            if len(actual_checksums) < raw_files_count:
                raise BackupError(
                    f"backup companion {key!r} is incomplete ({len(actual_checksums)}/{raw_files_count} files)",
                    path=str(expected),
                )
            if len(actual_checksums) > raw_files_count or len(declared_checksums) != raw_files_count:
                raise BackupError(
                    f"companion snapshot {key!r} file count mismatch ({len(actual_checksums)} on disk vs {raw_files_count} declared)",
                    path=str(expected),
                )
            clean_checksums: dict[str, str] = {}
            for sub_rel, expected_sha in declared_checksums.items():
                sub_rel_str = str(sub_rel)
                if not sub_rel_str or sub_rel_str.startswith("/") or "\\" in sub_rel_str or any(
                    seg in {"", ".", ".."} for seg in sub_rel_str.split("/")
                ):
                    raise BackupError(
                        f"companion snapshot {key!r} manifest contains invalid sub-path {sub_rel_str!r}",
                        path=str(manifest_file),
                    )
                sha_str = str(expected_sha or "").strip().lower()
                if not _SHA256_HEX_RE.match(sha_str):
                    raise BackupError(
                        f"companion snapshot {key!r} file {sub_rel_str!r} manifest is missing valid sha256 digest",
                        path=str(manifest_file),
                    )
                actual_sha = actual_checksums.get(sub_rel_str)
                if actual_sha != sha_str:
                    raise BackupError(
                        f"companion snapshot {key!r} file {sub_rel_str!r} content checksum mismatch",
                        path=str(expected / sub_rel_str),
                    )
                clean_checksums[sub_rel_str] = sha_str
            extra_sub = sorted(set(actual_checksums) - set(clean_checksums))
            if extra_sub:
                raise BackupError(
                    f"companion snapshot {key!r} contains undeclared extra files: {extra_sub[:5]}",
                    path=str(expected),
                )
            allowed_dirs_under_comp.add(rel)
            _register_parent_dirs(rel)
            for sub_rel_str in clean_checksums:
                full_sub = f"{rel}/{sub_rel_str}"
                allowed_files_under_comp.add(full_sub)
                _register_parent_dirs(full_sub)
            verified_plan[key] = {
                "rel": rel,
                "kind": kind,
                "checksums": clean_checksums,
            }
        else:
            try:
                expected = _assert_no_symlink_components(comp_root, rel, expect_dir=False)
            except FileNotFoundError:
                raise BackupError(
                    f"backup companion {key!r} ({rel}) declared in manifest is missing",
                    path=str(comp_root / rel),
                ) from None
            expected_sha = str(meta.get("sha256") or "").strip().lower()
            if not _SHA256_HEX_RE.match(expected_sha):
                raise BackupError(
                    f"companion snapshot {key!r} ({rel}) manifest is missing valid sha256 digest",
                    path=str(manifest_file),
                )
            if _sha256_file(expected) != expected_sha:
                raise BackupError(
                    f"companion snapshot {key!r} ({rel}) content checksum mismatch",
                    path=str(expected),
                )
            if kind == "json_list":
                try:
                    parsed_list = json.loads(expected.read_text(encoding="utf-8") or "[]")
                    if not isinstance(parsed_list, list):
                        raise ValueError(f"{key} must be a JSON list")
                except (OSError, ValueError) as err:
                    raise BackupError(f"backup companion {key!r} is corrupted JSON: {err}", path=str(expected)) from err
            elif kind == "json_dict":
                try:
                    parsed_dict = json.loads(expected.read_text(encoding="utf-8") or "{}")
                    if not isinstance(parsed_dict, dict):
                        raise ValueError(f"{key} must be a JSON dict")
                except (OSError, ValueError) as err:
                    raise BackupError(f"backup companion {key!r} is corrupted JSON: {err}", path=str(expected)) from err
            elif kind == "sqlite":
                conn = sqlite3.connect(expected.resolve().as_uri() + "?immutable=1", uri=True, timeout=5.0)
                try:
                    conn.execute("PRAGMA busy_timeout = 5000")
                    integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
                except sqlite3.DatabaseError as err:
                    raise BackupError(f"companion snapshot {rel} is unreadable: {err}", path=str(expected)) from err
                finally:
                    conn.close()
                if integrity != "ok":
                    raise BackupError(f"companion snapshot {rel} failed integrity_check: {integrity}", path=str(expected))
            allowed_files_under_comp.add(rel)
            _register_parent_dirs(rel)
            verified_plan[key] = {
                "rel": rel,
                "kind": kind,
                "sha256": expected_sha,
            }

    # Strictly reject ANY undeclared file, directory, symlink, or special node anywhere inside `companions/`.
    if comp_root.is_dir():
        for dirpath, dirnames, filenames in os.walk(comp_root, onerror=_raise_companion_walk_error, followlinks=False):
            dirnames.sort()
            filenames.sort()
            cur = Path(dirpath)
            for dname in dirnames:
                dp = cur / dname
                st = os.lstat(dp)
                if stat.S_ISLNK(st.st_mode):
                    raise BackupError(f"companion snapshot contains forbidden symlink directory: {dp}", path=str(dp))
                rel_d = dp.relative_to(comp_root).as_posix()
                if rel_d not in allowed_dirs_under_comp:
                    raise BackupError(
                        f"companion snapshot contains undeclared directory not listed in manifest: {rel_d!r}",
                        path=str(dp),
                    )
            for fname in filenames:
                fp = cur / fname
                st = os.lstat(fp)
                if stat.S_ISLNK(st.st_mode):
                    raise BackupError(f"companion snapshot contains forbidden symlink file: {fp}", path=str(fp))
                if not stat.S_ISREG(st.st_mode):
                    raise BackupError(f"companion snapshot contains non-regular file: {fp}", path=str(fp))
                rel_f = fp.relative_to(comp_root).as_posix()
                if rel_f not in allowed_files_under_comp:
                    raise BackupError(
                        f"companion snapshot contains undeclared file not listed in manifest: {rel_f!r}",
                        path=str(fp),
                    )

    return verified_plan


def _fence_restored_external_actions(*, primary_db: Path, workspace_root: Path) -> None:
    """Prevent historical backup restores from re-executing real-world external actions (`P0.1`)."""
    now_iso = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    mobile_db = workspace_root / "mobile" / "mobile.db"
    if mobile_db.is_file():
        mconn = sqlite3.connect(str(mobile_db), timeout=5.0)
        try:
            mconn.execute("PRAGMA busy_timeout = 5000")
            tables = {str(r[0]) for r in mconn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if "mobile_actions" in tables:
                mconn.execute(
                    """
                    UPDATE mobile_actions
                    SET status = 'RECONCILE_REQUIRED',
                        claim_token = '',
                        lease_expires_at = '',
                        error = CASE
                            WHEN error = '' THEN 'backup_restored_reconcile_required: 历史备份恢复后无法确认外部执行结果，请人工核对后再决定'
                            ELSE error
                        END,
                        updated_at = ?
                    WHERE status IN ('APPROVED', 'CLAIMED')
                    """,
                    (now_iso,),
                )
                mconn.commit()
        finally:
            mconn.close()
    if primary_db.is_file():
        pconn = sqlite3.connect(str(primary_db), timeout=5.0)
        try:
            pconn.execute("PRAGMA busy_timeout = 5000")
            tables = {str(r[0]) for r in pconn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if "tool_outbox" in tables:
                pconn.execute(
                    """
                    UPDATE tool_outbox
                    SET status = 'FAILED',
                        error = CASE
                            WHEN error = '' THEN 'outcome_unknown:backup_restored_reconcile_required'
                            ELSE error
                        END,
                        updated_at = ?
                    WHERE status = 'PENDING'
                    """,
                    (now_iso,),
                )
                # P1.3: Explicitly annotate restored AWAITING_APPROVAL actions so operators must verify
                # the external side effect did not already occur before re-approving.
                pconn.execute(
                    """
                    UPDATE tool_outbox
                    SET error = CASE
                            WHEN error LIKE 'restored_from_backup:%' THEN error
                            WHEN error = '' THEN 'restored_from_backup: 历史备份恢复的待审批动作，请先核对外部系统是否已执行'
                            ELSE 'restored_from_backup: ' || error
                        END,
                        updated_at = ?
                    WHERE status = 'AWAITING_APPROVAL'
                    """,
                    (now_iso,),
                )
            if "standing_grants" in tables:
                # P2-REQ-06 / P2-REQ-14: Fence all restored ACTIVE StandingGrants so no
                # historical backup restore can resurrect autonomous external write authority.
                pconn.execute(
                    """
                    UPDATE standing_grants
                    SET status = 'FENCED_RESTORE',
                        updated_at = ?
                    WHERE status = 'ACTIVE'
                    """,
                    (now_iso,),
                )
            pconn.commit()
        finally:
            pconn.close()


def _stage_restore_bundle(
    workspace: WorkspaceSettings,
    *,
    candidate: Path,
    snapshot_dir: Path,
    staging_root: Path,
    verified_companions: dict[str, dict[str, object]] | None,
) -> Path:
    """Build and verify the ENTIRE restored state inside `staging_root` strictly from the verified manifest (`B-06`)."""
    staging_root.mkdir(parents=True, exist_ok=True)
    # Fail-closed check on live revocation tombstones before staging ANY restore bundle so a
    # corrupted/tampered tombstone file can never be silently ignored on restore.
    try:
        rev_ids, rev_shas = load_revoked_device_tombstones(workspace.root_path, strict=True)
    except TombstoneError as err:
        raise BackupError(
            f"device revocation tombstones are corrupted or unsafe; refusing restore fail-closed: {err.message}",
            path=str(workspace.root_path / ".service" / "revoked_devices.json"),
        ) from err

    staged_db = staging_root / "daedalus.db"
    shutil.copy2(candidate, staged_db)
    _chmod_private(staged_db, 0o600)

    if verified_companions:
        comp_root = snapshot_dir / "companions"
        for key, item in verified_companions.items():
            rel = str(item["rel"])
            kind = str(item["kind"])
            if kind == "sqlite":
                src = _assert_no_symlink_components(comp_root, rel, expect_dir=False)
                dst = staging_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                _chmod_private(dst, 0o600)
                if _sha256_file(dst) != str(item["sha256"]):
                    raise BackupError(f"staged companion {key!r} ({rel}) checksum mismatch", path=str(dst))
            elif key == "mobile_devices":
                dev_src = _assert_no_symlink_components(comp_root, rel, expect_dir=False)
                raw_bytes = dev_src.read_bytes()
                if hashlib.sha256(raw_bytes).hexdigest() != str(item["sha256"]):
                    raise BackupError(f"staged companion {key!r} ({rel}) checksum mismatch", path=str(dev_src))
                loaded_devs = json.loads(raw_bytes.decode("utf-8") or "[]")
                if not isinstance(loaded_devs, list):
                    raise BackupError("staged mobile_devices.json is not a JSON list", path=str(dev_src))
                if rev_ids or rev_shas:
                    loaded_devs = [
                        row
                        for row in loaded_devs
                        if isinstance(row, dict)
                        and str(row.get("device_id") or "") not in rev_ids
                        and str(row.get("token_sha256") or "") not in rev_shas
                    ]
                dev_dst = staging_root / rel
                dev_dst.parent.mkdir(parents=True, exist_ok=True)
                dev_dst.write_text(json.dumps(loaded_devs, ensure_ascii=False, indent=2), encoding="utf-8")
                _chmod_private(dev_dst, 0o600)
            elif kind in {"json_list", "json_dict"}:
                svc_src = _assert_no_symlink_components(comp_root, rel, expect_dir=False)
                svc_dst = staging_root / rel
                svc_dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(svc_src, svc_dst)
                _chmod_private(svc_dst, 0o600)
                if _sha256_file(svc_dst) != str(item["sha256"]):
                    raise BackupError(f"staged companion {key!r} ({rel}) checksum mismatch", path=str(svc_dst))
            elif kind == "dir":
                _assert_no_symlink_components(comp_root, rel, expect_dir=True)
                dir_dst = staging_root / rel
                dir_dst.mkdir(parents=True, exist_ok=True)
                checksums_map = item["checksums"]
                if not isinstance(checksums_map, dict):
                    raise BackupError(f"staged companion {key!r} missing checksums map", path=str(dir_dst))
                for sub_rel, expected_sha in checksums_map.items():
                    src_f = _assert_no_symlink_components(comp_root / rel, str(sub_rel), expect_dir=False)
                    dst_f = dir_dst / str(sub_rel)
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_f, dst_f)
                    if _sha256_file(dst_f) != str(expected_sha):
                        raise BackupError(
                            f"staged companion {key!r} file {sub_rel!r} checksum mismatch",
                            path=str(dst_f),
                        )
                staged_tree = _tree_checksums(dir_dst)
                if staged_tree != checksums_map:
                    raise BackupError(
                        f"staged companion {key!r} directory does not match manifest",
                        path=str(dir_dst),
                    )

    _fence_restored_external_actions(primary_db=staged_db, workspace_root=staging_root)
    staged_check = _verify(staged_db)
    if not staged_check.verified:
        raise BackupError(
            f"staged restored database failed verification before swap: integrity={staged_check.integrity} sequence_ok={staged_check.sequence_ok}",
            path=str(staged_db),
        )
    for _, rel in COMPANION_SQLITE_DATABASES:
        staged_comp = staging_root / rel
        if staged_comp.is_file():
            conn = sqlite3.connect(staged_comp.resolve().as_uri() + "?immutable=1", uri=True, timeout=5.0)
            try:
                conn.execute("PRAGMA busy_timeout = 5000")
                integ = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
            finally:
                conn.close()
            if integ != "ok":
                raise BackupError(f"staged companion {rel} failed post-fence integrity_check: {integ}", path=str(staged_comp))
    return staged_db


RESTORE_JOURNAL_NAME = ".restore-journal.json"


@contextlib.contextmanager
def open_workspace_store(workspace: WorkspaceSettings) -> Iterator[tuple[EventStore, WorkspaceWriterLock]]:
    """Pin one generation across recovery, SQLite initialization and the last WAL close."""
    root = workspace.root_path.resolve()
    writer = WorkspaceWriterLock(root / ".runtime_writer.lock", instance_id=new_id("rt"))
    if not writer.try_acquire():
        raise BackupError("workspace is owned by another active Dae-Wings instance; refusing concurrent write", path=str(root))
    try:
        reconcile_interrupted_restore(root)
        with EventStore(workspace.database_path) as store:
            yield store, writer
    finally:
        writer.release()


_SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


def _rollback_restore_plan(journal: Path, data: dict[str, object]) -> tuple[int, int]:
    """Validate the whole plan before deleting anything. Never guess which DB owns a WAL."""
    entries = data.get("entries")
    owner = data.get("sidecar_owner")
    if not isinstance(entries, list) or not entries or owner not in (None, "original", "replacement"):
        raise BackupError("invalid restore journal entries or sidecar ownership", path=str(journal))
    root = journal.parent.resolve()
    allowed = {root / "daedalus.db", *(root / rel for rel, _ in _ALLOWED_COMPANION_SPECS.values())}
    # Older bundles also included the rebuildable workspace index.
    allowed.add(root / _SOURCE_INDEX_REL)
    databases = {path for path in allowed if path.suffix == ".db"}
    sidecars = {Path(str(db) + suffix): db for db in databases for suffix in _SQLITE_SIDECARS}
    originals: dict[Path, bool] = {}
    moved: dict[Path, Path] = {}
    installed: list[Path] = []
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("had_live"), bool):
            raise BackupError("invalid restore journal entry", path=str(journal))
        live = Path(str(item.get("live") or ""))
        aside = Path(str(item.get("aside") or ""))
        if live.is_symlink() or aside.is_symlink():
            raise BackupError("linked restore journal entry", path=str(live))
        live, aside = live.resolve(), aside.resolve()
        db = sidecars.get(live, live)
        suffix = live.name[len(db.name):]
        if (
            live in originals
            or db not in allowed
            or aside.parent != live.parent
            or not aside.name.startswith(db.name + ".replaced-")
            or not aside.name.endswith(suffix)
            or (live in sidecars and item.get("staged"))
        ):
            raise BackupError("unsafe restore journal entry", path=str(live))
        had_live = item["had_live"]
        originals[live] = had_live
        if aside.exists():
            if not had_live:
                raise BackupError("unexpected restore aside", path=str(aside))
            moved[live] = aside
        elif had_live and (not live.exists() or owner == "replacement"):
            raise BackupError("missing original restore entry", path=str(live))
        if live in sidecars or not live.exists() or (had_live and live not in moved):
            continue
        if owner == "original" or not item.get("staged") or Path(item["staged"]).exists():
            raise BackupError("ambiguous installed restore entry", path=str(live))
        installed.append(live)

    if root / "daedalus.db" not in originals:
        raise BackupError("restore journal lacks primary database", path=str(journal))
    for path, db in sidecars.items():
        if db not in originals:
            continue
        if owner is not None and path not in originals:
            raise BackupError("incomplete SQLite restore group", path=str(db))
        if not path.exists() or owner == "original":
            continue
        if owner is None:
            # Legacy interleaved swaps could leave an original WAL beside the
            # replacement DB. Without an aside or an explicit absence, preserve it.
            if db not in installed:
                continue
            if path not in moved and originals.get(path, True):
                if path.name.endswith("-shm") or not path.stat().st_size:
                    continue  # no committed data; leave unclaimed files untouched
                raise BackupError("ambiguous SQLite sidecar ownership; manual recovery required", path=str(path))
        if db not in installed:
            raise BackupError("unexpected SQLite sidecar without installed database", path=str(path))
        installed.append(path)

    # Remove all replacement files before returning ANY originals. The persisted
    # barrier makes a second crash during rollback safe, even after WAL rename.
    for path in reversed(installed):
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    if owner == "replacement":
        data["sidecar_owner"] = "original"
        atomic_json(journal, data)
    for live, aside in reversed(moved.items()):
        if live.exists():
            raise BackupError("cannot overwrite live file during restore rollback", path=str(live))
        aside.rename(live)
    return len(moved), len(installed)


def reconcile_interrupted_restore(workspace_root: Path) -> dict[str, object]:
    """Detect and automatically recover an interrupted restore transaction on startup (`P0.2`).

    - If no `.restore-journal.json` exists: no-op.
    - If `phase in {'swapping', 'verifying'}` (process crashed/killed mid-restore): automatically rolls back
      partially-installed files and restores every `.replaced-*` aside file back to its live path.
    - If rollback fails OR the journal is unreadable / already `rollback_incomplete`: FAILS CLOSED with
      `BackupError` so the runtime refuses to dispatch against a mixed workspace state.
    """
    root = Path(workspace_root).resolve()
    journal_path = root / RESTORE_JOURNAL_NAME
    if journal_path.is_symlink():
        raise BackupError("refusing symlinked restore journal", path=str(journal_path))
    if not journal_path.exists():
        return {"recovered": False, "status": "clean"}
    try:
        raw = json.loads(journal_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("journal root must be a JSON object")
    except (OSError, ValueError) as exc:
        raise BackupError(
            f"corrupted restore journal at {journal_path}; manual recovery required before starting runtime: {exc}",
            path=str(journal_path),
        ) from exc

    phase = str(raw.get("phase") or "")
    if phase == "rollback_incomplete":
        prev_errs = raw.get("rollback_errors") or []
        raise BackupError(
            f"incomplete restore rollback recorded in {journal_path} ({prev_errs}); manual recovery required",
            path=str(journal_path),
        )
    if phase not in {"swapping", "verifying"}:
        raise BackupError(
            f"unrecognized restore journal phase {phase!r} at {journal_path}; manual recovery required",
            path=str(journal_path),
        )

    try:
        restored_count, removed_count = _rollback_restore_plan(journal_path, raw)
    except (OSError, BackupError) as exc:
        raw["phase"] = "rollback_incomplete"
        raw["rollback_errors"] = [str(exc)]
        atomic_json(journal_path, raw)
        raise BackupError(
            f"interrupted restore recovery failed ({exc}); journal preserved at {journal_path}",
            path=str(journal_path),
        ) from exc

    # Historical journals can reinstall an old cache during rollback and contain
    # no entries for mission-local indexes. Never expose them to the next reader.
    _invalidate_source_indexes(root)
    staging_str = str(raw.get("staging_root") or "").strip()
    if staging_str:
        staging_p = Path(staging_str)
        if staging_p.exists() and staging_p.parent == root and staging_p.name.startswith(".restore-staging-"):
            shutil.rmtree(staging_p, ignore_errors=True)
    journal_path.unlink(missing_ok=True)
    return {
        "recovered": True,
        "status": "rolled_back_interrupted_restore",
        "restored_count": restored_count,
        "removed_installed_count": removed_count,
    }


def _swap_staged_into_workspace(
    workspace: WorkspaceSettings,
    *,
    staging_root: Path,
    staged_db: Path,
    has_companions: bool,
    stamp: str,
) -> tuple[str, Path]:
    """Evacuate the entire old generation before installing any replacement."""
    root = workspace.root_path.resolve()
    target = root / "daedalus.db"
    staging_root = staging_root.resolve()
    staged_db = staged_db.resolve()
    aside_db = target.with_name(f"daedalus.db.replaced-{stamp}")
    journal_path = root / RESTORE_JOURNAL_NAME

    # Build the complete deterministic swap plan BEFORE mutating any live file so a crash at any byte is recoverable.
    plan: list[tuple[Path, Path, Path | None]] = [
        (target, aside_db, staged_db),
    ]
    for suffix in _SQLITE_SIDECARS:
        plan.append((target.with_name(target.name + suffix), aside_db.with_name(aside_db.name + suffix), None))
    if has_companions:
        for _, rel in COMPANION_SQLITE_DATABASES:
            live_db = root / rel
            aside_c = live_db.with_name(f"{live_db.name}.replaced-{stamp}")
            staged_c = staging_root / rel
            plan.append((live_db, aside_c, staged_c if staged_c.is_file() else None))
            for suffix in _SQLITE_SIDECARS:
                plan.append((live_db.with_name(live_db.name + suffix), aside_c.with_name(aside_c.name + suffix), None))
        dev_live = root / ".service" / "mobile_devices.json"
        dev_staged = staging_root / ".service" / "mobile_devices.json"
        plan.append(
            (
                dev_live,
                dev_live.with_name(f"{dev_live.name}.replaced-{stamp}"),
                dev_staged if dev_staged.is_file() else None,
            )
        )
        for _, svc_rel, _ in _SERVICE_JSON_COMPANIONS:
            svc_live = root / svc_rel
            svc_staged = staging_root / svc_rel
            plan.append(
                (
                    svc_live,
                    svc_live.with_name(f"{svc_live.name}.replaced-{stamp}"),
                    svc_staged if svc_staged.is_file() else None,
                )
            )
        for _, rel in _COMPANION_DIR_SPECS:
            dir_live = root / rel
            dir_staged = staging_root / rel
            plan.append(
                (
                    dir_live,
                    dir_live.with_name(f"{dir_live.name}.replaced-{stamp}"),
                    dir_staged if dir_staged.is_dir() else None,
                )
            )

    for live, aside, _ in plan:
        if live.is_symlink() or live.resolve() != live or aside.exists() or aside.is_symlink():
            raise BackupError("unsafe restore destination or existing aside", path=str(live))
    journal_data: dict[str, object] = {
        "stamp": stamp,
        "sidecar_owner": "original",
        "phase": "swapping",
        "staging_root": str(staging_root),
        "created_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "entries": [
            {
                "live": str(live),
                "aside": str(aside),
                "staged": str(staged) if staged is not None else "",
                "had_live": live.exists(),
            }
            for live, aside, staged in plan
        ],
    }
    atomic_json(journal_path, journal_data)
    moved = ""
    try:
        for live, aside, _ in plan:
            if live.exists():
                live.rename(aside)
                if live == target:
                    moved = str(aside)
        journal_data["sidecar_owner"] = "replacement"
        atomic_json(journal_path, journal_data)
        for live, _, staged in plan:
            if staged is not None:
                live.parent.mkdir(parents=True, exist_ok=True)
                staged.rename(live)
                if live.suffix == ".db" or (live.parent.name == ".service" and live.suffix == ".json"):
                    _chmod_private(live, 0o600)
        journal_data["phase"] = "verifying"
        atomic_json(journal_path, journal_data)
    except Exception as swap_err:
        try:
            reconcile_interrupted_restore(root)
        except BackupError as rollback_err:
            raise BackupError(f"restore swap failed ({swap_err}) AND rollback was incomplete: {rollback_err}", path=str(target)) from swap_err
        raise BackupError(f"restore swap failed and was rolled back cleanly: {swap_err}", path=str(target)) from swap_err
    return moved, journal_path


def _prune_old_backups(root: Path, *, max_keep: int) -> int:
    if max_keep <= 0 or not root.is_dir():
        return 0
    dirs = sorted((p for p in root.iterdir() if p.is_dir()), reverse=True)
    removed = 0
    for stale in dirs[max_keep:]:
        shutil.rmtree(stale, ignore_errors=True)
        removed += 1
    return removed


def create_backup(
    workspace: WorkspaceSettings,
    *,
    label: str = "",
    skip_if_unchanged: bool = False,
    max_keep: int = 0,
) -> BackupResult:
    """Snapshot the event store with the SQLite backup API and verify the copy.

    When `skip_if_unchanged=True`, an existing verified backup with the exact same
    `(events, last_event_id, schema_version)` is reused instead of duplicating the
    SQLite database on disk. When `max_keep > 0`, older backup directories beyond
    that retention limit are pruned automatically.
    """
    source = workspace.database_path
    if not source.is_file():
        raise BackupError(f"no database to back up at {source}", path=str(source))

    live_events, live_last, live_version, live_fp = _source_state(workspace)
    if skip_if_unchanged and workspace.backups_path.is_dir():
        for existing in list_backups(workspace):
            if (
                existing.get("verified") is True
                and existing.get("events") == live_events
                and existing.get("last_event_id") == live_last
                and existing.get("schema_version") == live_version
                and existing.get("state_fingerprint") == live_fp
            ):
                db_path = Path(str(existing["path"])) / "daedalus.db"
                if db_path.is_file():
                    pruned = _prune_old_backups(workspace.backups_path, max_keep=max_keep)
                    return BackupResult(
                        path=str(existing["path"]),
                        database=str(db_path),
                        bytes=db_path.stat().st_size,
                        events=live_events,
                        schema_version=live_version,
                        integrity=str(existing.get("integrity", "ok")),
                        sequence_ok=bool(existing.get("sequence_ok", True)),
                        verified=True,
                        manifest=str(Path(str(existing["path"])) / "manifest.json"),
                        reused=True,
                        pruned_backups=pruned,
                    )
            break

    safe_label = ""
    if label:
        raw_label = str(label).strip()
        if "\x00" in raw_label or "/" in raw_label or "\\" in raw_label or ".." in raw_label:
            raise BackupError(f"backup label contains forbidden path characters: {label!r}")
        safe_label = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_label).strip(".-")
        if not safe_label:
            raise BackupError(f"backup label is invalid after sanitization: {label!r}")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
    name = f"{stamp}{'-' + safe_label if safe_label else ''}"
    backups_root = workspace.backups_path.resolve()
    target_dir = (backups_root / name).resolve()
    if not target_dir.is_relative_to(backups_root) or target_dir == backups_root:
        raise BackupError(f"backup target escapes backups directory: {label!r}")
    target_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private(target_dir, 0o700)
    target = target_dir / "daedalus.db"

    # The backup API, not a file copy: a live WAL database copied byte-for-byte can be torn.
    src = sqlite3.connect(str(source), timeout=5.0)
    try:
        src.execute("PRAGMA busy_timeout = 5000")
        dst = sqlite3.connect(str(target), timeout=5.0)
        try:
            dst.execute("PRAGMA busy_timeout = 5000")
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    _chmod_private(target, 0o600)

    verification = _verify(target)
    companions = _snapshot_companions(workspace, target_dir)
    manifest_path = target_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "created_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "label": label,
                "source": str(source),
                "events": verification.events,
                "last_event_id": verification.last_event_id,
                "schema_version": verification.schema_version,
                "state_fingerprint": live_fp,
                "companions": companions,
                "rebuildable_indexes": list(REBUILDABLE_INDEX_DATABASES),
                "integrity": verification.integrity,
                "sequence_ok": verification.sequence_ok,
                "verified": verification.verified,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    if verification.schema_version != SCHEMA_VERSION:
        logger.warning(
            "backup schema version %s differs from the running version %s%s",
            verification.schema_version,
            SCHEMA_VERSION,
            " (it will be migrated on open)" if verification.schema_version < SCHEMA_VERSION else " (this backup was written by a newer Daedalus)",
        )
    if not verification.verified:
        raise BackupError(
            "the backup failed verification and must not be trusted: "
            f"integrity={verification.integrity} "
            f"sequence_ok={verification.sequence_ok} "
            f"broken={verification.broken_aggregates[:5]}",
            path=str(target),
        )

    pruned = _prune_old_backups(workspace.backups_path, max_keep=max_keep)
    logger.info("backup verified: %d events, integrity=%s", verification.events, verification.integrity)
    return BackupResult(
        path=str(target_dir),
        database=str(target),
        bytes=target.stat().st_size,
        events=verification.events,
        schema_version=verification.schema_version,
        integrity=verification.integrity,
        sequence_ok=verification.sequence_ok,
        verified=verification.verified,
        manifest=str(manifest_path),
        reused=False,
        pruned_backups=pruned,
    )


def restore_backup(
    workspace: WorkspaceSettings,
    *,
    source: str,
    force: bool = False,
) -> RestoreResult:
    """Restore a verified snapshot, moving any existing database aside.

    Enforces workspace writer-lock exclusion (refusing restore while a live service holds
    `.runtime_writer.lock`), verifies all manifest-declared companions, fences restored
    external actions to `RECONCILE_REQUIRED`/`outcome_unknown`, and preserves device revocations.
    """
    writer_lock = WorkspaceWriterLock(workspace.root_path / ".runtime_writer.lock", instance_id="cli-restore")
    if not writer_lock.try_acquire():
        raise BackupError(
            "工作区正被运行中的服务持有写锁（.runtime_writer.lock）；请先停止服务再执行恢复。",
            path=str(workspace.root_path),
        )
    try:
        reconcile_interrupted_restore(workspace.root_path)
        candidate = Path(source).expanduser()
        if candidate.is_symlink():
            raise BackupError(f"refusing symlinked backup source: {candidate}", path=str(candidate))
        if candidate.is_dir():
            candidate = candidate / "daedalus.db"
        if candidate.is_symlink():
            raise BackupError(f"refusing symlinked snapshot database: {candidate}", path=str(candidate))
        if not candidate.is_file():
            raise BackupError(f"no snapshot database at {candidate}", path=str(candidate))

        verification = _verify(candidate)
        if not verification.verified:
            raise BackupError(
                f"refusing to restore a snapshot that does not verify: integrity={verification.integrity} sequence_ok={verification.sequence_ok}",
                path=str(candidate),
            )
        verified_companions = _verify_companions(candidate.parent)

        target = workspace.database_path
        if target.exists() and not force:
            raise BackupError(
                f"{target} already exists; pass --force to replace it. The current database will be moved aside, never deleted.",
                path=str(target),
            )
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
        staging_root = workspace.root_path / f".restore-staging-{stamp}"
        keep_staging = False
        try:
            staged_db = _stage_restore_bundle(
                workspace,
                candidate=candidate,
                snapshot_dir=candidate.parent,
                staging_root=staging_root,
                verified_companions=verified_companions,
            )
            _invalidate_source_indexes(workspace.root_path, staged_db=staged_db)
            moved, journal_path = _swap_staged_into_workspace(
                workspace,
                staging_root=staging_root,
                staged_db=staged_db,
                has_companions=verified_companions is not None,
                stamp=stamp,
            )
            restored = _verify(target)
            if not restored.verified:
                reconcile_interrupted_restore(workspace.root_path)
                raise BackupError(
                    "the restored database failed post-swap verification and was rolled back cleanly",
                    path=str(target),
                )
            journal_path.unlink(missing_ok=True)
        except BackupError:
            if (workspace.root_path / RESTORE_JOURNAL_NAME).exists():
                keep_staging = True
            raise
        finally:
            if not keep_staging:
                shutil.rmtree(staging_root, ignore_errors=True)
        logger.info("restored %d events from %s", restored.events, candidate)
        return RestoreResult(
            restored_from=str(candidate),
            database=str(target),
            previous_moved_to=moved,
            events=restored.events,
            integrity=restored.integrity,
            verified=restored.verified,
        )
    finally:
        writer_lock.release()


def list_backups(workspace: WorkspaceSettings) -> list[dict[str, object]]:
    """Every snapshot with its manifest, newest first."""
    root = workspace.backups_path
    if not root.is_dir():
        return []
    found: list[dict[str, object]] = []
    for entry in sorted(root.iterdir(), reverse=True):
        manifest = entry / "manifest.json"
        database = entry / "daedalus.db"
        if not database.is_file():
            continue
        payload: dict[str, object] = {"path": str(entry), "database": str(database)}
        if manifest.is_file():
            try:
                payload.update(json.loads(manifest.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                payload["manifest_error"] = "unreadable"
        found.append(payload)
    return found
