"""Phase 0 verification: SQLite Schema v8 migration, blob deduplication, and backup rotation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from daedalus.application.backup import create_backup, list_backups
from daedalus.config import WorkspaceSettings
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.infrastructure.store.schema import SCHEMA_VERSION


def test_v7_database_migrates_losslessly_to_v8_with_all_dots_tables(tmp_path: Path) -> None:
    """An existing v7 workspace migrates cleanly to v8 while preserving every prior event."""
    db_path = tmp_path / "legacy-v7.db"
    with EventStore(db_path) as store:
        # Record a real event, then simulate a v7 database by removing v8 tables and rolling user_version back.
        store.append(
            aggregate_id="run_legacy_1",
            execution_id="exec_legacy_1",
            event_type="RunCreated",
            actor="test",
            payload={"goal_id": "g1"},
            expected_sequence=1,
        )

    raw = sqlite3.connect(str(db_path))
    try:
        for table in ("blobs", "missions", "sessions", "tool_outbox", "memories", "triggers"):
            raw.execute(f"DROP TABLE IF EXISTS {table}")
        raw.execute("PRAGMA user_version = 7")
        raw.commit()
    finally:
        raw.close()

    with EventStore(db_path) as migrated:
        version = int(migrated.connection.execute("PRAGMA user_version").fetchone()[0])
        assert version == SCHEMA_VERSION == 8
        assert migrated.verify_sequences() == []
        events = migrated.events_for("run_legacy_1")
        assert len(events) == 1 and events[0].event_type == "RunCreated"

        tables = {
            str(r[0])
            for r in migrated.connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {"blobs", "missions", "sessions", "tool_outbox", "memories", "triggers"} <= tables

        # Deduplication constraints must be enforced structurally at the database level.
        migrated.connection.execute(
            """
            INSERT INTO tool_outbox (
                outbox_id, idempotency_key, tool_name, risk_level, args_digest, created_at, updated_at
            ) VALUES ('ob1', 'idem-1', 'send_email', 'external_mutating', 'abc', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')
            """
        )
        with pytest.raises(sqlite3.IntegrityError):
            migrated.connection.execute(
                """
                INSERT INTO tool_outbox (
                    outbox_id, idempotency_key, tool_name, risk_level, args_digest, created_at, updated_at
                ) VALUES ('ob2', 'idem-1', 'send_email', 'external_mutating', 'abc', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')
                """
            )

        migrated.connection.execute(
            """
            INSERT INTO memories (
                memory_id, scope, layer, content, content_sha256, created_at, updated_at
            ) VALUES ('m1', 'global', 'semantic', 'prefers dark mode', 'sha-1', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')
            """
        )
        with pytest.raises(sqlite3.IntegrityError):
            migrated.connection.execute(
                """
                INSERT INTO memories (
                    memory_id, scope, layer, content, content_sha256, created_at, updated_at
                ) VALUES ('m2', 'global', 'semantic', 'prefers dark mode', 'sha-1', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')
                """
            )


def test_content_addressed_blob_store_deduplicates_compresses_redacts_and_prunes(
    tmp_path: Path,
) -> None:
    """Identical large payloads written 50 times occupy only one compressed blob on disk."""
    store = ContentAddressedBlobStore(tmp_path / "blobs")
    large_report = {
        "experiment": "long-run-check",
        "rows": [{"step": i, "summary": "repeated diagnostic block " * 20} for i in range(60)],
    }

    first = store.put_json(large_report)
    assert not first.deduplicated
    assert first.compressed
    assert first.stored_bytes < first.raw_bytes // 5

    for _ in range(49):
        again = store.put_json(large_report)
        assert again.deduplicated
        assert again.sha256 == first.sha256

    assert store.list_digests() == [first.sha256]
    assert store.get_json(first.sha256) == large_report

    # Secret redaction applies before persistence by default.
    secret_ref = store.put_text("token is sk-abcdefghijklmnopqrstuvwxyz012345")
    stored_text = store.get_text(secret_ref.sha256)
    assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in stored_text

    # Tampered blob on disk fails digest verification closed.
    blob_file = next((tmp_path / "blobs").rglob(f"{secret_ref.sha256}.*"))
    blob_file.write_bytes(b"corrupted content")
    with pytest.raises(ValueError, match="digest mismatch"):
        store.get_bytes(secret_ref.sha256)

    # Prune removes unreferenced blobs while keeping referenced ones intact.
    reclaimed = store.prune_unreferenced(referenced_digests=[first.sha256])
    assert reclaimed["removed_files"] == 1
    assert reclaimed["reclaimed_bytes"] > 0
    assert store.list_digests() == [first.sha256]


def test_backup_skip_if_unchanged_and_retention_rotation(tmp_path: Path) -> None:
    """Repeated backups with no new events do not duplicate SQLite files; max_keep prunes old ones."""
    ws = WorkspaceSettings(root=str(tmp_path / "ws"))
    with EventStore(ws.database_path) as store:
        store.append(
            aggregate_id="run_b1",
            execution_id="exec_b1",
            event_type="RunCreated",
            actor="test",
            payload={"step": 1},
            expected_sequence=1,
        )

    b1 = create_backup(ws, label="auto", skip_if_unchanged=True, max_keep=2)
    assert b1.verified and not b1.reused
    assert len(list_backups(ws)) == 1

    # No new events -> reuses b1 without copying the database again.
    b2 = create_backup(ws, label="auto", skip_if_unchanged=True, max_keep=2)
    assert b2.verified and b2.reused
    assert b2.path == b1.path
    assert len(list_backups(ws)) == 1

    # Append 2 more events and take backups -> max_keep=2 retains only the newest 2.
    for seq in (2, 3):
        with EventStore(ws.database_path) as store:
            store.append(
                aggregate_id="run_b1",
                execution_id="exec_b1",
                event_type="RunStepCommitted",
                actor="test",
                payload={"step": seq},
                expected_sequence=seq,
            )
        result = create_backup(ws, label=f"seq{seq}", skip_if_unchanged=True, max_keep=2)
        assert result.verified and not result.reused

    backups = list_backups(ws)
    assert len(backups) == 2
    assert backups[0]["events"] == 3
    assert backups[1]["events"] == 2
