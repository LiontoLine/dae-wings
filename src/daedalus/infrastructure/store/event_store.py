"""SQLite-backed event store and projections (Spec §5, §18).

The contract this class enforces, in order, inside a single transaction:

1. **Precondition** — the caller already resolved the FSM next state.
2. **Sequence** — `MAX(sequence) + 1` for the aggregate, or refuse the write. A gap
   means two writers raced or history was tampered with; either way we stop
   (`SequenceConflict`, Spec §5.3).
3. **Append** — the event row is inserted.
4. **Project** — the derived read model is updated from the same event.
5. **Commit** — one transaction, so a crash can never leave the projection ahead of
   the log (Spec §4.2).

Idempotency (`idempotency` table, Spec §5.2) is claimed *inside the same
transaction* as the effect it guards, so a duplicate request cannot slip between the
claim and the write.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from daedalus.domain.events import Event, append_event_factory
from daedalus.domain.identity import Owner, Role
from daedalus.domain.ids import utc_now
from daedalus.errors import SequenceConflict
from daedalus.infrastructure.redact import assert_clean, redact
from daedalus.infrastructure.store.schema import initialize_schema


def idempotency_key(execution_id: str, step_id: str, operation_type: str) -> str:
    """`execution_id + step_id + operation_type` (Spec §5.2)."""
    return f"{execution_id}:{step_id}:{operation_type}"


class IdempotentReplay(Exception):
    """Raised internally to signal 'already done, here is the stored result'."""

    def __init__(self, key: str, result: dict[str, Any]) -> None:
        super().__init__(f"operation already completed: {key}")
        self.key = key
        self.result = result


class _BufferedCursor:
    """A fully-materialised result set, so a read cannot be interleaved with another thread.

    Locking `execute` alone was not enough, and the failure it produced was subtle: a worker
    thread running a statement between a caller's `execute` and its `fetchone` could invalidate
    the result set, so `fetchone()` returned `None` for a row that certainly exists. A resume
    crashed with `'NoneType' object is not subscriptable` roughly once in twelve runs.

    Materialising inside the lock removes the window entirely, and it needs no change at any
    call site: `execute(...).fetchone()` keeps working and is now atomic. The cost is that a
    SELECT is read in full — acceptable because every projection read here is small and bounded
    by a run or a step.
    """

    __slots__ = ("_index", "_rows", "description", "lastrowid", "rowcount")

    def __init__(
        self,
        rows: list[Any],
        description: Any,
        lastrowid: int | None,
        rowcount: int,
    ) -> None:
        self._rows = rows
        self._index = 0
        self.description = description
        self.lastrowid = lastrowid
        self.rowcount = rowcount

    def fetchone(self) -> Any:
        if self._index >= len(self._rows):
            return None
        row = self._rows[self._index]
        self._index += 1
        return row

    def fetchmany(self, size: int | None = None) -> list[Any]:
        count = len(self._rows) - self._index if size is None else size
        chunk = self._rows[self._index : self._index + max(0, count)]
        self._index += len(chunk)
        return chunk

    def fetchall(self) -> list[Any]:
        remaining = self._rows[self._index :]
        self._index = len(self._rows)
        return remaining

    def __iter__(self) -> Any:
        while self._index < len(self._rows):
            row = self._rows[self._index]
            self._index += 1
            yield row

    def close(self) -> None:
        self._rows = []
        self._index = 0


class _SerializedConnection:
    """Serialises access to one SQLite connection across threads.

    A SQLite connection is bound to the thread that created it, and the service legitimately
    touches the store from the ASGI thread *and* from the dispatcher's worker threads. Rather
    than sprinkle locks through every query, the connection is wrapped once.

    The contract: **a statement and its result set are one atomic unit.** `execute` takes the
    lock, runs the statement, and reads any rows before releasing it. A caller can still hold
    the lock for a whole transaction through `transaction()`, and nested calls work because the
    lock is re-entrant.
    """

    __slots__ = ("_connection", "_lock")

    def __init__(self, connection: sqlite3.Connection, lock: threading.RLock) -> None:
        self._connection = connection
        self._lock = lock

    def execute(self, *args: Any, **kwargs: Any) -> _BufferedCursor:
        with self._lock:
            cursor = self._connection.execute(*args, **kwargs)
            description = cursor.description
            rows = cursor.fetchall() if description is not None else []
            return _BufferedCursor(rows, description, cursor.lastrowid, cursor.rowcount)

    def executemany(self, *args: Any, **kwargs: Any) -> _BufferedCursor:
        with self._lock:
            cursor = self._connection.executemany(*args, **kwargs)
            return _BufferedCursor([], cursor.description, cursor.lastrowid, cursor.rowcount)

    def executescript(self, *args: Any, **kwargs: Any) -> _BufferedCursor:
        with self._lock:
            cursor = self._connection.executescript(*args, **kwargs)
            description = cursor.description
            rows = cursor.fetchall() if description is not None else []
            return _BufferedCursor(rows, description, cursor.lastrowid, cursor.rowcount)

    def commit(self) -> None:
        with self._lock:
            self._connection.commit()

    def rollback(self) -> None:
        with self._lock:
            self._connection.rollback()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    @property
    def row_factory(self) -> Any:
        return self._connection.row_factory

    @row_factory.setter
    def row_factory(self, value: Any) -> None:
        self._connection.row_factory = value

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)


class EventStore:
    """Append-only event log plus its rebuildable projections.

    Safe to share across threads: the service runs several runs concurrently on a bounded
    pool while the console reads projections from the ASGI thread.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # `check_same_thread=False` is required because the connection outlives the thread
        # that opened it; `_SerializedConnection` is what makes that safe.
        self._raw = sqlite3.connect(
            str(self.path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._raw.row_factory = sqlite3.Row
        self._connection = _SerializedConnection(self._raw, self._lock)
        for pragma in (
            "PRAGMA journal_mode=WAL",
            "PRAGMA synchronous=FULL",
            "PRAGMA foreign_keys=ON",
            "PRAGMA busy_timeout=5000",
        ):
            with self._lock:
                self._raw.execute(pragma)
        initialize_schema(self._raw)
        if os.name == "posix":
            for target in (
                self.path,
                self.path.with_name(self.path.name + "-wal"),
                self.path.with_name(self.path.name + "-shm"),
            ):
                if target.is_file():
                    with suppress(OSError):
                        os.chmod(target, 0o600)

    # ------------------------------------------------------------------ basics
    @property
    def connection(self) -> Any:
        return self._connection

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> EventStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        """One atomic unit of work. Holds the store lock for its whole duration.

        Holding the lock across the transaction is what makes `BEGIN IMMEDIATE ... COMMIT`
        meaningful when several threads share the connection: without it, a second thread
        could interleave a statement into someone else's transaction.
        """
        with self._lock:
            self._raw.execute("BEGIN IMMEDIATE")
            try:
                yield self._connection
            except BaseException:
                self._raw.execute("ROLLBACK")
                raise
            else:
                self._raw.execute("COMMIT")

    # ------------------------------------------------------------------ events
    def append(
        self,
        *,
        aggregate_id: str,
        execution_id: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any] | None = None,
        correlation_id: str = "",
        causation_id: str = "",
        expected_sequence: int | None = None,
    ) -> Event:
        """Append one event at the next sequence for its aggregate."""
        clean_payload = redact(payload or {})
        assert_clean(clean_payload, where=f"event {event_type} payload")
        with self.transaction() as connection:
            sequence = self._next_sequence_in(connection, aggregate_id)
            if expected_sequence is not None and expected_sequence != sequence:
                raise SequenceConflict(
                    f"aggregate {aggregate_id} expected sequence {expected_sequence} but the log is at {sequence}",
                    aggregate_id=aggregate_id,
                    expected=expected_sequence,
                    actual=sequence,
                )
            event = append_event_factory(
                aggregate_id=aggregate_id,
                execution_id=execution_id,
                sequence=sequence,
                event_type=event_type,
                actor=actor,
                payload=clean_payload,
                correlation_id=correlation_id,
                causation_id=causation_id or self._last_event_id_in(connection, aggregate_id),
            )
            self._insert_event(connection, event)
        return event

    def _next_sequence_in(self, connection: sqlite3.Connection, aggregate_id: str) -> int:
        row = connection.execute(
            "SELECT COALESCE(MAX(sequence), 0) AS seq FROM events WHERE aggregate_id = ?",
            (aggregate_id,),
        ).fetchone()
        return int(row["seq"]) + 1

    def _last_event_id_in(self, connection: sqlite3.Connection, aggregate_id: str) -> str:
        """The most recent event on this aggregate: the cause of the next one."""
        row = connection.execute(
            "SELECT event_id FROM events WHERE aggregate_id = ? ORDER BY sequence DESC LIMIT 1",
            (aggregate_id,),
        ).fetchone()
        return str(row["event_id"]) if row is not None else ""

    def _insert_event(self, connection: sqlite3.Connection, event: Event) -> None:
        connection.execute(
            """
            INSERT INTO events (
                event_id, aggregate_id, execution_id, sequence, event_type,
                schema_version, actor, timestamp, correlation_id, causation_id,
                payload, body_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.aggregate_id,
                event.execution_id,
                event.sequence,
                event.event_type,
                event.schema_version,
                event.actor,
                event.timestamp,
                event.correlation_id,
                event.causation_id,
                json.dumps(dict(event.payload), sort_keys=True, separators=(",", ":")),
                event.digest(),
            ),
        )

    def append_in_transaction(
        self,
        *,
        aggregate_id: str,
        execution_id: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any] | None = None,
        correlation_id: str = "",
        causation_id: str = "",
    ) -> Event:
        """Append inside a caller-managed transaction.

        The caller is responsible for having opened `transaction()`. Sequence is read
        and used inside that same transaction so two writers cannot interleave.
        """
        clean_payload = redact(payload or {})
        assert_clean(clean_payload, where=f"event {event_type} payload")
        sequence = self._next_sequence_in(self._connection, aggregate_id)
        event = append_event_factory(
            aggregate_id=aggregate_id,
            execution_id=execution_id,
            sequence=sequence,
            event_type=event_type,
            actor=actor,
            payload=clean_payload,
            correlation_id=correlation_id,
            # Auto-wired when the caller does not say: an event is caused by the previous event
            # on its own aggregate. Without this, `causation_id` was serialised as "" forever and
            # the causal chain Spec §5.1 asks for did not exist.
            causation_id=causation_id or self._last_event_id_in(self._connection, aggregate_id),
        )
        self._insert_event(self._connection, event)
        return event

    def events_for(
        self,
        aggregate_id: str,
        *,
        after_sequence: int = 0,
    ) -> list[Event]:
        rows = self._connection.execute(
            """
            SELECT * FROM events
            WHERE aggregate_id = ? AND sequence > ?
            ORDER BY sequence ASC
            """,
            (aggregate_id, after_sequence),
        ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def event_count(self) -> int:
        row = self._connection.execute("SELECT COUNT(*) AS n FROM events").fetchone()
        return int(row["n"])

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> Event:
        return Event(
            event_id=row["event_id"],
            aggregate_id=row["aggregate_id"],
            execution_id=row["execution_id"],
            sequence=int(row["sequence"]),
            event_type=row["event_type"],
            actor=row["actor"],
            payload=json.loads(row["payload"]),
            schema_version=int(row["schema_version"]),
            timestamp=row["timestamp"],
            correlation_id=row["correlation_id"],
            causation_id=row["causation_id"],
        )

    def verify_sequences(self) -> list[str]:
        """Return a list of aggregate ids whose sequence is not 1..n without gaps."""
        broken: list[str] = []
        rows = self._connection.execute(
            """
            SELECT aggregate_id, COUNT(*) AS n, MIN(sequence) AS lo, MAX(sequence) AS hi
            FROM events GROUP BY aggregate_id
            """
        ).fetchall()
        for row in rows:
            count = int(row["n"])
            if int(row["lo"]) != 1 or int(row["hi"]) != count:
                broken.append(str(row["aggregate_id"]))
        return broken

    def list_runs(self) -> list[dict[str, Any]]:
        rows = self._connection.execute("SELECT * FROM runs ORDER BY created_at ASC").fetchall()
        return [dict(row) for row in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        row = self._connection.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return dict(row) if row is not None else None

    def list_unfinished_missions(self, *, limit: int = 20) -> list[dict[str, Any]]:
        try:
            rows = self._connection.execute(
                """
                SELECT mission_id, title, status, updated_at
                FROM missions
                WHERE status IN ('RUNNING', 'PAUSED', 'AWAITING_APPROVAL', 'WAITING_EVENT')
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
        return [dict(row) for row in rows]

    def list_events_by_prefix(self, prefix: str, *, limit: int = 20) -> list[Event]:
        rows = self._connection.execute(
            """
            SELECT * FROM events
            WHERE aggregate_id LIKE ?
            ORDER BY rowid DESC
            LIMIT ?
            """,
            (f"{prefix}%", max(1, min(int(limit), 200))),
        ).fetchall()
        return [self._row_to_event(row) for row in rows]

    # --------------------------------------------------------- owner registry (v4)
    def upsert_owner(self, owner: Owner) -> None:
        self._connection.execute(
            """
            INSERT INTO owners (
                owner_id, display_name, role, secret_env, key_fingerprint, created_at,
                revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(owner_id) DO UPDATE SET
                display_name = excluded.display_name,
                role = excluded.role,
                secret_env = excluded.secret_env,
                key_fingerprint = excluded.key_fingerprint,
                revoked_at = excluded.revoked_at
            """,
            (
                owner.owner_id,
                owner.display_name,
                owner.role.value,
                owner.secret_env,
                owner.key_fingerprint,
                owner.created_at or utc_now(),
                owner.revoked_at,
            ),
        )

    def get_owner(self, owner_id: str) -> Owner | None:
        row = self._connection.execute("SELECT * FROM owners WHERE owner_id = ?", (owner_id,)).fetchone()
        return self._row_to_owner(row) if row else None

    def list_owners(self, *, include_revoked: bool = False) -> list[Owner]:
        sql = "SELECT * FROM owners"
        if not include_revoked:
            sql += " WHERE revoked_at = ''"
        sql += " ORDER BY created_at ASC, owner_id ASC"
        return [self._row_to_owner(row) for row in self._connection.execute(sql)]

    def revoke_owner(self, owner_id: str) -> bool:
        cursor = self._connection.execute(
            "UPDATE owners SET revoked_at = ? WHERE owner_id = ? AND revoked_at = ''",
            (utc_now(), owner_id),
        )
        return bool(cursor.rowcount)

    def owner_count(self, *, include_revoked: bool = False) -> int:
        """How many owners exist. `include_revoked` matters for the enforcement decision:
        revoking the last owner must not look like "this workspace never had a registry"."""
        sql = "SELECT COUNT(*) AS n FROM owners"
        if not include_revoked:
            sql += " WHERE revoked_at = ''"
        row = self._connection.execute(sql).fetchone()
        return int(row["n"]) if row else 0

    @staticmethod
    def _row_to_owner(row: Any) -> Owner:
        return Owner(
            owner_id=str(row["owner_id"]),
            role=Role(str(row["role"])),
            display_name=str(row["display_name"]),
            secret_env=str(row["secret_env"]),
            key_fingerprint=str(row["key_fingerprint"]),
            created_at=str(row["created_at"]),
            revoked_at=str(row["revoked_at"]),
        )

    # --------------------------------------------------------------- metrics
    def record_metric(
        self,
        *,
        name: str,
        value: float,
        unit: str = "",
        run_id: str = "",
        step_id: str = "",
        labels: dict[str, Any] | None = None,
    ) -> None:
        self._connection.execute(
            """
            INSERT INTO metrics (name, value, unit, run_id, step_id, labels, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                float(value),
                unit,
                run_id,
                step_id,
                json.dumps(redact(labels or {}), sort_keys=True, separators=(",", ":")),
                utc_now(),
            ),
        )

    def metric_summary(self) -> dict[str, Any]:
        """Aggregate persisted runtime, provider, mission, and historical run metrics."""

        def _scalar(sql: str, *params: object) -> float:
            try:
                row = self._connection.execute(sql, params).fetchone()
                return float((row[0] if row is not None else 0) or 0)
            except sqlite3.OperationalError:
                return 0.0

        return {
            "provider_attempts": int(_scalar("SELECT COUNT(*) FROM metrics WHERE name = 'provider_attempts'")),
            "provider_reported_tokens": int(_scalar("SELECT COALESCE(SUM(value),0) FROM metrics WHERE name = 'provider_reported_tokens'")),
            "provider_latency_ms": round(_scalar("SELECT COALESCE(SUM(value),0) FROM metrics WHERE name = 'provider_latency_ms'"), 2),
            "llm_tokens": int(_scalar("SELECT COALESCE(SUM(value),0) FROM metrics WHERE name = 'llm_tokens'")),
            "llm_calls": int(_scalar("SELECT COUNT(*) FROM metrics WHERE name = 'llm_calls'")),
            "total_missions": int(_scalar("SELECT COUNT(*) FROM missions")),
            "completed_missions": int(_scalar("SELECT COUNT(*) FROM missions WHERE status = 'COMPLETED'")),
            "paused_missions": int(_scalar("SELECT COUNT(*) FROM missions WHERE status = 'PAUSED'")),
            "total_runs": int(_scalar("SELECT COUNT(*) FROM runs")),
            "completed_runs": int(_scalar("SELECT COUNT(*) FROM runs WHERE status = 'COMPLETED'")),
        }
