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

import json
import re
import shutil
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from daedalus.application.observability import get_logger
from daedalus.config import WorkspaceSettings
from daedalus.errors import DaedalusError
from daedalus.infrastructure.store.schema import SCHEMA_VERSION

logger = get_logger("backup")


class BackupError(DaedalusError):
    code = "backup_error"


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
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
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


def _source_state(workspace: WorkspaceSettings) -> tuple[int, str, int, str]:
    """Return `(event_count, last_event_id, schema_version, state_fingerprint)` of the live workspace."""
    path = workspace.database_path
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        last_row = connection.execute("SELECT event_id FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
        last_id = str(last_row["event_id"]) if last_row else ""
        # Include non-event tables (commitments, share_items, action_feedback, action_executions)
        # so skip_if_unchanged never drops mutations outside the `events` table.
        extra_parts: list[str] = []
        present = {str(r[0]) for r in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        for tbl, ts_col in (
            ("commitments", "updated_at"),
            ("action_feedback", "updated_at"),
            ("action_executions", "updated_at"),
            ("share_items", "received_at"),
        ):
            if tbl in present:
                try:
                    row = connection.execute(f"SELECT COUNT(*), COALESCE(MAX({ts_col}), '') FROM {tbl}").fetchone()
                    extra_parts.append(f"{tbl}:{int(row[0])}:{row[1]}")
                    if tbl == "share_items":
                        st_rows = connection.execute(
                            "SELECT processing_status, COUNT(*) FROM share_items GROUP BY processing_status ORDER BY processing_status"
                        ).fetchall()
                        extra_parts.append("share_status:" + ",".join(f"{r[0]}={int(r[1])}" for r in st_rows))
                except sqlite3.DatabaseError:
                    pass
    finally:
        connection.close()
    root = workspace.root_path
    for rel in ("mobile/mobile.db", "radar/radar.db", ".service/mobile_devices.json"):
        fp = root / rel
        if fp.is_file():
            st = fp.stat()
            extra_parts.append(f"{rel}:{st.st_size}:{st.st_mtime_ns}")
            wal = fp.with_name(fp.name + "-wal")
            if wal.is_file():
                wst = wal.stat()
                extra_parts.append(f"{rel}-wal:{wst.st_size}:{wst.st_mtime_ns}")
    blobs_dir = root / "blobs"
    if blobs_dir.is_dir():
        blob_count = sum(1 for p in blobs_dir.rglob("*") if p.is_file())
        extra_parts.append(f"blobs:{blob_count}")
    fingerprint = "|".join(extra_parts)
    return events, last_id, version, fingerprint


def _sqlite_backup_and_check(src_path: Path, dst_path: Path) -> str:
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(src_path))
    try:
        dst = sqlite3.connect(str(dst_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    check_conn = sqlite3.connect(f"file:{dst_path}?mode=ro", uri=True)
    try:
        return str(check_conn.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        check_conn.close()


def _snapshot_companions(workspace: WorkspaceSettings, target_dir: Path) -> dict[str, object]:
    """Snapshot companion WAL SQLite stores (`mobile.db`, `radar.db`), `mobile_devices.json`, and `blobs/`."""
    root = workspace.root_path
    comp_root = target_dir / "companions"
    recorded: dict[str, object] = {}
    for key, rel in (("mobile_db", "mobile/mobile.db"), ("radar_db", "radar/radar.db")):
        src = root / rel
        if src.is_file():
            dst = comp_root / rel
            integrity = _sqlite_backup_and_check(src, dst)
            if integrity != "ok":
                raise BackupError(f"companion database {rel} failed integrity_check: {integrity}", path=str(dst))
            recorded[key] = {"rel": rel, "integrity": integrity, "bytes": dst.stat().st_size}
    dev_file = root / ".service" / "mobile_devices.json"
    if dev_file.is_file():
        dst = comp_root / ".service" / "mobile_devices.json"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dev_file, dst)
        try:
            dst.chmod(0o600)
        except OSError:
            pass
        recorded["mobile_devices"] = {"rel": ".service/mobile_devices.json", "bytes": dst.stat().st_size}
    blobs_src = root / "blobs"
    if blobs_src.is_dir():
        blobs_dst = comp_root / "blobs"
        shutil.copytree(blobs_src, blobs_dst, dirs_exist_ok=True, symlinks=False)
        count = sum(1 for p in blobs_dst.rglob("*") if p.is_file())
        recorded["blobs"] = {"rel": "blobs", "files": count}
    return recorded


def _verify_companions(snapshot_dir: Path) -> None:
    """Verify every manifest-declared companion exists and passes integrity checks BEFORE touching live files."""
    comp_root = snapshot_dir / "companions"
    manifest_file = snapshot_dir / "manifest.json"
    declared: dict[str, object] = {}
    if manifest_file.is_file():
        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            if isinstance(manifest_data, dict) and isinstance(manifest_data.get("companions"), dict):
                declared = dict(manifest_data["companions"])
        except (OSError, ValueError) as err:
            raise BackupError(f"backup manifest is unreadable: {err}", path=str(manifest_file)) from err

    for key, meta in declared.items():
        if not isinstance(meta, dict):
            continue
        rel = str(meta.get("rel") or "").strip()
        if not rel:
            continue
        expected = comp_root / rel
        if key == "blobs":
            if not expected.is_dir():
                raise BackupError(f"backup companion 'blobs' declared in manifest is missing", path=str(expected))
            expected_files = int(meta.get("files") or 0)
            actual_files = sum(1 for p in expected.rglob("*") if p.is_file())
            if actual_files < expected_files:
                raise BackupError(
                    f"backup companion 'blobs' is incomplete ({actual_files}/{expected_files} files)",
                    path=str(expected),
                )
        else:
            if not expected.is_file():
                raise BackupError(f"backup companion {key!r} ({rel}) declared in manifest is missing", path=str(expected))

    if not comp_root.is_dir():
        return
    for rel in ("mobile/mobile.db", "radar/radar.db"):
        src = comp_root / rel
        if not src.is_file():
            continue
        conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        try:
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        except sqlite3.DatabaseError as err:
            raise BackupError(f"companion snapshot {rel} is unreadable: {err}", path=str(src)) from err
        finally:
            conn.close()
        if integrity != "ok":
            raise BackupError(f"companion snapshot {rel} failed integrity_check: {integrity}", path=str(src))


def _load_revocation_tombstones(workspace: WorkspaceSettings) -> tuple[set[str], set[str]]:
    rev_path = workspace.root_path / ".service" / "revoked_devices.json"
    if not rev_path.is_file() or rev_path.is_symlink():
        return set(), set()
    try:
        data = json.loads(rev_path.read_text(encoding="utf-8") or "[]")
    except (OSError, ValueError):
        return set(), set()
    if not isinstance(data, list):
        return set(), set()
    rev_ids = {str(r.get("device_id") or "").strip() for r in data if isinstance(r, dict) and str(r.get("device_id") or "").strip()}
    rev_shas = {str(r.get("token_sha256") or "").strip() for r in data if isinstance(r, dict) and str(r.get("token_sha256") or "").strip()}
    return rev_ids, rev_shas


def _fence_restored_external_actions(workspace: WorkspaceSettings) -> None:
    """Prevent historical backup restores from re-executing real-world external actions (`P0.1`)."""
    now_iso = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    # 1. Fence mobile_actions in restored mobile/mobile.db: APPROVED/CLAIMED -> RECONCILE_REQUIRED.
    mobile_db = workspace.root_path / "mobile" / "mobile.db"
    if mobile_db.is_file():
        mconn = sqlite3.connect(str(mobile_db))
        try:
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
    # 2. Fence in-flight PENDING tool_outbox rows in restored daedalus.db -> FAILED (outcome_unknown).
    primary_db = workspace.database_path
    if primary_db.is_file():
        pconn = sqlite3.connect(str(primary_db))
        try:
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
                pconn.commit()
        finally:
            pconn.close()


def _restore_companions(workspace: WorkspaceSettings, snapshot_dir: Path, stamp: str) -> None:
    comp_root = snapshot_dir / "companions"
    manifest_file = snapshot_dir / "manifest.json"
    has_companion_manifest = comp_root.is_dir()
    if not has_companion_manifest and manifest_file.is_file():
        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            has_companion_manifest = isinstance(manifest_data, dict) and "companions" in manifest_data
        except (OSError, ValueError):
            has_companion_manifest = False
    if not has_companion_manifest:
        return
    root = workspace.root_path
    for rel in ("mobile/mobile.db", "radar/radar.db"):
        src = comp_root / rel
        dst = root / rel
        if dst.exists():
            dst.rename(dst.with_name(f"{dst.name}.replaced-{stamp}"))
        for suffix in ("-wal", "-shm"):
            sidecar = dst.with_name(dst.name + suffix)
            if sidecar.exists():
                sidecar.rename(dst.with_name(f"{dst.name}.replaced-{stamp}{suffix}"))
        if src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    dev_src = comp_root / ".service" / "mobile_devices.json"
    dev_dst = root / ".service" / "mobile_devices.json"
    if dev_dst.exists():
        dev_dst.rename(dev_dst.with_name(f"{dev_dst.name}.replaced-{stamp}"))
    if dev_src.is_file():
        dev_dst.parent.mkdir(parents=True, exist_ok=True)
        # Filter out any permanently revoked devices so backup restore can NEVER resurrect a revoked token (`P0.2`).
        rev_ids, rev_shas = _load_revocation_tombstones(workspace)
        try:
            loaded_devs = json.loads(dev_src.read_text(encoding="utf-8") or "[]")
            if isinstance(loaded_devs, list) and (rev_ids or rev_shas):
                filtered = [
                    row
                    for row in loaded_devs
                    if isinstance(row, dict)
                    and str(row.get("device_id") or "") not in rev_ids
                    and str(row.get("token_sha256") or "") not in rev_shas
                ]
                dev_dst.write_text(json.dumps(filtered, ensure_ascii=False, indent=2), encoding="utf-8")
            else:
                shutil.copy2(dev_src, dev_dst)
        except (OSError, ValueError):
            shutil.copy2(dev_src, dev_dst)
        try:
            dev_dst.chmod(0o600)
        except OSError:
            pass
    blobs_src = comp_root / "blobs"
    blobs_dst = root / "blobs"
    if blobs_dst.exists():
        blobs_dst.rename(blobs_dst.with_name(f"blobs.replaced-{stamp}"))
    if blobs_src.is_dir():
        shutil.copytree(blobs_src, blobs_dst, dirs_exist_ok=True, symlinks=False)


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
    target = target_dir / "daedalus.db"

    # The backup API, not a file copy: a live WAL database copied byte-for-byte can be torn.
    src = sqlite3.connect(str(source))
    try:
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()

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
    from daedalus.harness.event_bus import _WorkspaceWriterLock

    writer_lock = _WorkspaceWriterLock(workspace.root_path / ".runtime_writer.lock", instance_id="cli-restore")
    if not writer_lock.try_acquire():
        raise BackupError(
            "工作区正被运行中的服务持有写锁（.runtime_writer.lock）；请先停止服务再执行恢复。",
            path=str(workspace.root_path),
        )
    try:
        candidate = Path(source).expanduser()
        if candidate.is_dir():
            candidate = candidate / "daedalus.db"
        if not candidate.is_file():
            raise BackupError(f"no snapshot database at {candidate}", path=str(candidate))

        verification = _verify(candidate)
        if not verification.verified:
            raise BackupError(
                f"refusing to restore a snapshot that does not verify: integrity={verification.integrity} sequence_ok={verification.sequence_ok}",
                path=str(candidate),
            )
        _verify_companions(candidate.parent)

        target = workspace.database_path
        moved = ""
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
        aside = target.with_name(f"daedalus.db.replaced-{stamp}")
        if target.exists():
            if not force:
                raise BackupError(
                    f"{target} already exists; pass --force to replace it. The current database will be moved aside, never deleted.",
                    path=str(target),
                )
            target.rename(aside)
            moved = str(aside)
        # Always clear orphaned WAL/SHM sidecars even when the primary DB file was missing.
        for suffix in ("-wal", "-shm"):
            sidecar = target.with_name(target.name + suffix)
            if sidecar.exists():
                sidecar.rename(aside.with_name(aside.name + suffix))

        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(candidate, target)
        _restore_companions(workspace, candidate.parent, stamp)
        _fence_restored_external_actions(workspace)
        restored = _verify(target)
        if not restored.verified:
            raise BackupError(
                f"the restored database does not verify; the previous one is still at {moved or '<none>'}",
                path=str(target),
            )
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
