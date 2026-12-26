"""Transactional side-effect outbox for external and privileged Dots actions.

Every L2/L3 tool call records an immutable intent row (`tool_outbox`) and an
audit event in the same SQLite transaction *before* touching any external
system. On replay, crash recovery, or lease retry:

- An already-`EXECUTED` idempotency key returns the stored deduplicated blob
  result without invoking the external tool a second time.
- A `PENDING` intent (process died mid-flight) fails closed with
  `in_flight_conflict=True` rather than blindly double-sending an email,
  webhook, or payment.
- `AWAITING_APPROVAL` intents freeze the exact `args_digest` until explicitly
  approved (or rejected), preventing TOCTOU argument tampering.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from daedalus.domain.canonical import digest_of
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import OutboxStatus, ToolCall, ToolResult, ToolSpec
from daedalus.infrastructure.blob_store import BlobRef, ContentAddressedBlobStore
from daedalus.infrastructure.redact import redact_text
from daedalus.infrastructure.store.event_store import EventStore


def compute_batch_manifest_digest(items: Sequence[Mapping[str, Any]]) -> str:
    """Canonical SHA-256 manifest digest for atomic batch approval/rejection."""
    if not items:
        raise OutboxError("batch items must be non-empty")
    seen: set[str] = set()
    normalized_raw: list[tuple[str, str]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise OutboxError("batch item must be a mapping")
        oid = str(item.get("outbox_id") or "").strip()
        exp_digest = str(item.get("expected_args_digest") or "").strip()
        if not oid:
            raise OutboxError("batch item missing outbox_id")
        if oid in seen:
            raise OutboxError(f"duplicate outbox_id in batch: {oid}")
        seen.add(oid)
        normalized_raw.append((oid, exp_digest))
    normalized_raw.sort(key=lambda pair: pair[0])
    normalized_list = [
        {"outbox_id": oid, "expected_args_digest": exp_digest}
        for oid, exp_digest in normalized_raw
    ]
    return digest_of(normalized_list)


class OutboxError(DaedalusError):
    code = "outbox_error"


@dataclass(frozen=True, slots=True)
class OutboxRecord:
    outbox_id: str
    idempotency_key: str
    mission_id: str
    session_id: str
    tool_name: str
    risk_level: str
    args_digest: str
    tainted_context: bool
    status: OutboxStatus
    approval_id: str = ""
    result_blob_sha256: str = ""
    error: str = ""
    created_at: str = ""
    executed_at: str = ""
    updated_at: str = ""

    @staticmethod
    def from_row(row: Any) -> OutboxRecord:
        data = dict(row)
        return OutboxRecord(
            outbox_id=str(data["outbox_id"]),
            idempotency_key=str(data["idempotency_key"]),
            mission_id=str(data["mission_id"]),
            session_id=str(data["session_id"]),
            tool_name=str(data["tool_name"]),
            risk_level=str(data["risk_level"]),
            args_digest=str(data["args_digest"]),
            tainted_context=bool(data["tainted_context"]),
            status=OutboxStatus(str(data["status"])),
            approval_id=str(data["approval_id"] or ""),
            result_blob_sha256=str(data["result_blob_sha256"] or ""),
            error=str(data["error"] or ""),
            created_at=str(data["created_at"] or ""),
            executed_at=str(data["executed_at"] or ""),
            updated_at=str(data["updated_at"] or ""),
        )


@dataclass(frozen=True, slots=True)
class PrepareOutcome:
    record: OutboxRecord
    can_execute: bool
    replayed: bool = False
    in_flight_conflict: bool = False
    cached_result: ToolResult | None = None


class ToolOutbox:
    """SQLite-backed transactional outbox paired with deduplicated blob storage."""

    def __init__(self, store: EventStore, blob_store: ContentAddressedBlobStore) -> None:
        self.store = store
        self.blob_store = blob_store

    def _record_blob_row(self, connection: sqlite3.Connection, ref: BlobRef, now: str) -> None:
        connection.execute(
            """
            INSERT INTO blobs (
                blob_sha256, media_type, raw_bytes, stored_bytes, compressed,
                created_at, last_accessed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(blob_sha256) DO UPDATE SET last_accessed_at = excluded.last_accessed_at
            """,
            (
                ref.sha256,
                ref.media_type,
                ref.raw_bytes,
                ref.stored_bytes,
                1 if ref.compressed else 0,
                now,
                now,
            ),
        )

    def _append_outbox_event(
        self,
        connection: sqlite3.Connection,
        *,
        outbox_id: str,
        session_id: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
    ) -> None:
        del connection
        self.store.append_in_transaction(
            aggregate_id=f"outbox:{outbox_id}",
            execution_id=session_id or outbox_id,
            event_type=event_type,
            actor=actor,
            payload=payload,
        )

    def _load_cached_result(self, record: OutboxRecord) -> ToolResult | None:
        if not record.result_blob_sha256:
            return None
        payload = self.blob_store.get_json(record.result_blob_sha256)
        return ToolResult(
            call_id=str(payload.get("call_id", "")),
            tool_name=str(payload.get("tool_name", record.tool_name)),
            ok=bool(payload.get("ok", True)),
            output=str(payload.get("output", "")),
            error=str(payload.get("error", "")),
            tainted=bool(payload.get("tainted", False)),
            blob_sha256=record.result_blob_sha256,
            snapshot_id=str(payload.get("snapshot_id", "")),
            truncated=bool(payload.get("truncated", False)),
            extra={
                **dict(payload.get("extra") or {}),
                "replayed_from_outbox": True,
                "outbox_id": record.outbox_id,
            },
        )

    def get(self, outbox_id: str) -> OutboxRecord | None:
        row = self.store.connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
        return OutboxRecord.from_row(row) if row else None

    def get_by_idempotency_key(self, idempotency_key: str) -> OutboxRecord | None:
        row = self.store.connection.execute("SELECT * FROM tool_outbox WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
        return OutboxRecord.from_row(row) if row else None

    def prepare(
        self,
        call: ToolCall,
        spec: ToolSpec,
        *,
        mission_id: str,
        session_id: str,
        turn: int,
        tainted_context: bool,
        require_approval: bool,
    ) -> PrepareOutcome:
        """Atomically record a new intent or reconcile an existing idempotency key."""
        idem_key = call.resolved_idempotency_key(session_id=session_id, turn=turn)
        args_digest = call.args_digest()
        now = utc_now()

        with self.store.transaction() as connection:
            existing_row = connection.execute("SELECT * FROM tool_outbox WHERE idempotency_key = ?", (idem_key,)).fetchone()
            if existing_row is not None:
                record = OutboxRecord.from_row(existing_row)
                if record.tool_name != spec.name or record.args_digest != args_digest:
                    raise OutboxError(f"idempotency key {idem_key!r} reused with different tool or arguments")
                if record.status is OutboxStatus.EXECUTED:
                    return PrepareOutcome(
                        record=record,
                        can_execute=False,
                        replayed=True,
                        cached_result=self._load_cached_result(record),
                    )
                if record.status is OutboxStatus.PENDING:
                    return PrepareOutcome(
                        record=record,
                        can_execute=False,
                        in_flight_conflict=True,
                    )
                return PrepareOutcome(record=record, can_execute=False)

            outbox_id = new_id("outbox")
            initial_status = OutboxStatus.AWAITING_APPROVAL if require_approval else OutboxStatus.PENDING
            connection.execute(
                """
                INSERT INTO tool_outbox (
                    outbox_id, idempotency_key, mission_id, session_id, tool_name,
                    risk_level, args_digest, tainted_context, status, approval_id,
                    result_blob_sha256, error, created_at, executed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?, '', ?)
                """,
                (
                    outbox_id,
                    idem_key,
                    mission_id,
                    session_id,
                    spec.name,
                    spec.risk_level.value,
                    args_digest,
                    1 if tainted_context else 0,
                    initial_status.value,
                    now,
                    now,
                ),
            )
            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=session_id,
                event_type=("ToolActionApprovalRequested" if require_approval else "ToolActionIntentRecorded"),
                actor="harness.outbox",
                payload={
                    "outbox_id": outbox_id,
                    "idempotency_key": idem_key,
                    "mission_id": mission_id,
                    "session_id": session_id,
                    "tool_name": spec.name,
                    "risk_level": spec.risk_level.value,
                    "args_digest": args_digest,
                    "tainted_context": tainted_context,
                    "status": initial_status.value,
                },
            )
            inserted = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            record = OutboxRecord.from_row(inserted)
            return PrepareOutcome(record=record, can_execute=not require_approval)

    def approve_and_claim(
        self,
        outbox_id: str,
        *,
        approval_id: str,
        expected_args_digest: str = "",
        actor: str = "owner",
        instance_id: str = "",
    ) -> OutboxRecord:
        """Transition an AWAITING_APPROVAL intent to PENDING for single-shot execution."""
        if not approval_id.strip():
            raise OutboxError("approval_id is required to approve an outbox intent")
        now = utc_now()
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            if record.status is not OutboxStatus.AWAITING_APPROVAL:
                raise OutboxError(f"outbox intent {outbox_id} is {record.status.value}, not AWAITING_APPROVAL")
            if expected_args_digest and record.args_digest != expected_args_digest:
                raise OutboxError(f"outbox intent {outbox_id} args_digest mismatch; refusing tampered approval")
            connection.execute(
                """
                UPDATE tool_outbox
                SET status = ?, approval_id = ?, updated_at = ?
                WHERE outbox_id = ?
                """,
                (OutboxStatus.PENDING.value, approval_id, now, outbox_id),
            )
            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=record.session_id,
                event_type="ToolActionApproved",
                actor=actor,
                payload={
                    "outbox_id": outbox_id,
                    "approval_id": approval_id,
                    "args_digest": record.args_digest,
                    "tracks_execution_start": True,
                    "instance_id": str(instance_id or "")[:64],
                },
            )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def _assert_mission_session_executable_in_conn(
        self,
        connection: Any,
        *,
        mission_id: str = "",
        session_id: str = "",
        require_running_mission: bool = False,
    ) -> None:
        """Enforce mission status & session ownership inside the SQLite write transaction (`P0.1`)."""
        clean_mid = str(mission_id or "").strip()
        clean_sid = str(session_id or "").strip()
        if clean_mid:
            m_row = connection.execute(
                "SELECT status, active_session_id FROM missions WHERE mission_id = ?",
                (clean_mid,),
            ).fetchone()
            if m_row is not None:
                m_status = str(m_row["status"] or "")
                active_sid = str(m_row["active_session_id"] or "")
                if require_running_mission:
                    if m_status != "RUNNING":
                        raise OutboxError(f"mission {clean_mid} is {m_status}, not RUNNING")
                elif m_status in {"CANCELLED", "PAUSED", "COMPLETED", "FAILED"}:
                    raise OutboxError(f"mission {clean_mid} is {m_status}, refusing execution")
                if clean_sid and active_sid and active_sid != clean_sid and (require_running_mission or m_status == "RUNNING"):
                    raise OutboxError(
                        f"session {clean_sid} no longer owns mission {clean_mid} (active={active_sid})"
                    )
        if clean_sid:
            s_row = connection.execute(
                "SELECT status, mission_id FROM sessions WHERE session_id = ?",
                (clean_sid,),
            ).fetchone()
            if s_row is not None:
                s_status = str(s_row["status"] or "")
                s_mid = str(s_row["mission_id"] or "")
                if s_status != "RUNNING":
                    raise OutboxError(f"session {clean_sid} is {s_status}, not RUNNING")
                if clean_mid and s_mid and s_mid != clean_mid:
                    raise OutboxError(f"session {clean_sid} belongs to mission {s_mid}, not {clean_mid}")

    def assert_mission_session_executable(
        self,
        *,
        mission_id: str = "",
        session_id: str = "",
    ) -> None:
        """Serialized dispatch guard for non-outbox local tools (`P0.1`) using the same SQLite write lock."""
        if not mission_id and not session_id:
            return
        with self.store.transaction() as connection:
            self._assert_mission_session_executable_in_conn(
                connection,
                mission_id=mission_id,
                session_id=session_id,
                require_running_mission=True,
            )

    def mark_execution_started(
        self,
        outbox_id: str,
        *,
        mission_id: str = "",
        session_id: str = "",
        actor: str = "tool_executor",
        expected_tool_name: str = "",
        expected_args_digest: str = "",
        require_approved: bool = False,
        require_running_mission: bool = False,
    ) -> OutboxRecord:
        """Atomically verify mission/session ownership AND outbox eligibility, then mark execution started (`P0.1`).

        Because SQLite `BEGIN IMMEDIATE` strictly serializes this against `MissionManager.cancel_mission()`,
        `cancel_for_mission_cancellation()`, and `release_to_awaiting()`, a concurrent mission or outbox
        cancellation can NEVER overlap with a new tool dispatch.
        """
        now = utc_now()
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            eff_mid = str(mission_id or record.mission_id or "").strip()
            caller_sid = str(session_id or "").strip()
            self._assert_mission_session_executable_in_conn(
                connection,
                mission_id=eff_mid,
                session_id=caller_sid,
                require_running_mission=require_running_mission,
            )
            if record.status is not OutboxStatus.PENDING:
                raise OutboxError(f"outbox intent {outbox_id} is {record.status.value}, not executable PENDING")
            if expected_tool_name and record.tool_name != expected_tool_name:
                raise OutboxError(f"outbox intent {outbox_id} tool mismatch: expected {expected_tool_name!r}, got {record.tool_name!r}")
            if expected_args_digest and record.args_digest != expected_args_digest:
                raise OutboxError(f"outbox intent {outbox_id} args_digest mismatch")
            if require_approved and not record.approval_id:
                raise OutboxError(f"outbox intent {outbox_id} has no active approval_id")
            if self._has_execution_started_in_conn(connection, outbox_id, approval_id=record.approval_id):
                raise OutboxError(f"outbox intent {outbox_id} already started execution; refusing duplicate dispatch")
            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=caller_sid or record.session_id,
                event_type="AuditNote",
                actor=actor,
                payload={
                    "kind": "outbox_execution_started",
                    "outbox_id": outbox_id,
                    "approval_id": record.approval_id,
                    "tool_name": record.tool_name,
                    "started_at": now,
                },
            )
            return record

    def _has_execution_started_in_conn(
        self,
        connection: Any,
        outbox_id: str,
        *,
        approval_id: str = "",
    ) -> bool:
        del connection
        for ev in reversed(self.store.events_for(f"outbox:{outbox_id}")):
            if ev.event_type != "AuditNote":
                continue
            payload = ev.payload
            kind = str(payload.get("kind") or "")
            if kind == "outbox_approval_released" or (
                kind == "outbox_reconciled" and str(payload.get("reconciled_outcome") or "").upper() == "REAPPROVE"
            ):
                # Only care about starts AFTER the most recent release or REAPPROVE reconciliation
                return False
            if kind == "outbox_execution_started":
                started_appr = str(payload.get("approval_id") or "")
                if not approval_id or not started_appr or started_appr == approval_id:
                    return True
        return False

    def has_execution_started(self, outbox_id: str, *, approval_id: str = "") -> bool:
        return self._has_execution_started_in_conn(self.store.connection, outbox_id, approval_id=approval_id)

    def _has_execution_start_tracking(self, outbox_id: str, *, approval_id: str = "") -> bool:
        """Return True iff the matching ToolActionApproved event recorded v0.7+ start tracking.

        Legacy v0.6.2 databases lacked `mark_execution_started` instrumentation; absence of a
        start event on a legacy PENDING approval MUST NOT be assumed to mean unexecuted.
        """
        for ev in reversed(self.store.events_for(f"outbox:{outbox_id}")):
            if ev.event_type != "ToolActionApproved":
                continue
            ev_appr = str(ev.payload.get("approval_id") or "")
            if approval_id and ev_appr and ev_appr != approval_id:
                continue
            return bool(ev.payload.get("tracks_execution_start", False))
        return False

    def mark_outcome_unknown(
        self,
        outbox_id: str,
        *,
        reason: str,
        actor: str = "startup_reconcile",
    ) -> OutboxRecord:
        """Transition a PENDING intent whose execution state cannot be proved to FAILED (OUTCOME_UNKNOWN)."""
        now = utc_now()
        unknown_err = f"outcome_unknown: {reason[:360]}"
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            if record.status is not OutboxStatus.PENDING:
                return record
            connection.execute(
                """
                UPDATE tool_outbox
                SET status = ?, error = ?, updated_at = ?
                WHERE outbox_id = ?
                """,
                (OutboxStatus.FAILED.value, unknown_err, now, outbox_id),
            )
            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=record.session_id,
                event_type="AuditNote",
                actor=actor,
                payload={
                    "kind": "outbox_outcome_unknown",
                    "outbox_id": outbox_id,
                    "approval_id": record.approval_id,
                    "reason": reason[:360],
                },
            )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def execution_phase(self, record: OutboxRecord) -> str:
        """Return an unambiguous lifecycle phase without breaking SQLite schema v8 status checks."""
        if record.status is OutboxStatus.AWAITING_APPROVAL:
            return "AWAITING_APPROVAL"
        if record.status is OutboxStatus.EXECUTED:
            return "EXECUTED"
        if record.status is OutboxStatus.REJECTED:
            return "REJECTED"
        if record.status is OutboxStatus.FAILED:
            if str(record.error or "").startswith("outcome_unknown:"):
                return "OUTCOME_UNKNOWN"
            return "FAILED"
        if self.has_execution_started(record.outbox_id, approval_id=record.approval_id):
            return "EXECUTING"
        if record.approval_id:
            if self._has_execution_start_tracking(record.outbox_id, approval_id=record.approval_id):
                return "APPROVED_DISPATCHING"
            return "OUTCOME_UNKNOWN"
        return "PREPARING"

    def release_to_awaiting(
        self,
        outbox_id: str,
        *,
        reason: str,
        actor: str = "harness.runtime",
    ) -> OutboxRecord:
        """Revert an UNEXECUTED PENDING claim to AWAITING_APPROVAL; mark OUTCOME_UNKNOWN if already started."""
        now = utc_now()
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            if record.status is not OutboxStatus.PENDING:
                return record
            if self._has_execution_started_in_conn(connection, outbox_id, approval_id=record.approval_id):
                # Side effect already entered execution — NEVER silently re-open for duplicate execution!
                unknown_err = f"outcome_unknown: {reason[:360]}"
                connection.execute(
                    """
                    UPDATE tool_outbox
                    SET status = ?, error = ?, updated_at = ?
                    WHERE outbox_id = ?
                    """,
                    (OutboxStatus.FAILED.value, unknown_err, now, outbox_id),
                )
                self._append_outbox_event(
                    connection,
                    outbox_id=outbox_id,
                    session_id=record.session_id,
                    event_type="AuditNote",
                    actor=actor,
                    payload={
                        "kind": "outbox_outcome_unknown",
                        "outbox_id": outbox_id,
                        "approval_id": record.approval_id,
                        "reason": reason[:360],
                    },
                )
            else:
                connection.execute(
                    """
                    UPDATE tool_outbox
                    SET status = ?, approval_id = '', error = ?, updated_at = ?
                    WHERE outbox_id = ?
                    """,
                    (OutboxStatus.AWAITING_APPROVAL.value, reason[:400], now, outbox_id),
                )
                self._append_outbox_event(
                    connection,
                    outbox_id=outbox_id,
                    session_id=record.session_id,
                    event_type="AuditNote",
                    actor=actor,
                    payload={
                        "kind": "outbox_approval_released",
                        "outbox_id": outbox_id,
                        "reason": reason[:400],
                    },
                )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def batch_approve(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        manifest_digest: str,
        approved_by: str,
        confirm_restored: bool = False,
        instance_id: str = "",
    ) -> list[OutboxRecord]:
        """Atomically approve all items in one transaction; any failure rolls back 100%."""
        actual_digest = compute_batch_manifest_digest(items)
        if not manifest_digest or actual_digest != str(manifest_digest).strip():
            raise OutboxError("batch manifest_digest mismatch; refusing entire batch")
        actor = redact_text(str(approved_by or "").strip())
        if not actor:
            raise OutboxError("approved_by is required")
        now = utc_now()
        results: list[OutboxRecord] = []
        with self.store.transaction() as connection:
            validated: list[tuple[OutboxRecord, str]] = []
            for item in items:
                oid = str(item.get("outbox_id") or "").strip()
                exp_digest = str(item.get("expected_args_digest") or "").strip()
                row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (oid,)).fetchone()
                if row is None:
                    raise OutboxError(f"unknown outbox intent in batch: {oid}")
                rec = OutboxRecord.from_row(row)
                if rec.status is not OutboxStatus.AWAITING_APPROVAL:
                    raise OutboxError(f"outbox intent {oid} is {rec.status.value}, not AWAITING_APPROVAL")
                if not exp_digest or rec.args_digest != exp_digest:
                    raise OutboxError(f"outbox intent {oid} args_digest mismatch")
                if rec.error.startswith("restored_from_backup:") and not confirm_restored:
                    raise OutboxError(f"outbox intent {oid} was restored from backup; confirm_restored=True required")
                if rec.mission_id:
                    m_row = connection.execute(
                        "SELECT status FROM missions WHERE mission_id = ?",
                        (rec.mission_id,),
                    ).fetchone()
                    if m_row is not None and str(m_row["status"] or "") in {"CANCELLED", "COMPLETED", "FAILED"}:
                        raise OutboxError(f"mission {rec.mission_id} is {m_row['status']}, refusing batch approval")
                validated.append((rec, exp_digest))
            for rec, _exp_digest in validated:
                approval_id = new_id("appr")
                connection.execute(
                    "UPDATE tool_outbox SET status = ?, approval_id = ?, updated_at = ? WHERE outbox_id = ?",
                    (OutboxStatus.PENDING.value, approval_id, now, rec.outbox_id),
                )
                self._append_outbox_event(
                    connection,
                    outbox_id=rec.outbox_id,
                    session_id=rec.session_id,
                    event_type="ToolActionApproved",
                    actor=actor,
                    payload={
                        "outbox_id": rec.outbox_id,
                        "approval_id": approval_id,
                        "args_digest": rec.args_digest,
                        "manifest_digest": actual_digest,
                        "batch": True,
                        "tracks_execution_start": True,
                        "instance_id": str(instance_id or "")[:64],
                    },
                )
                updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (rec.outbox_id,)).fetchone()
                results.append(OutboxRecord.from_row(updated))
        return results

    def batch_reject(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        manifest_digest: str,
        rejected_by: str,
        reason: str = "rejected_by_operator",
    ) -> list[OutboxRecord]:
        """Atomically reject all items in one transaction; any failure rolls back 100%."""
        actual_digest = compute_batch_manifest_digest(items)
        if not manifest_digest or actual_digest != str(manifest_digest).strip():
            raise OutboxError("batch manifest_digest mismatch; refusing entire batch")
        actor = redact_text(str(rejected_by or "").strip())
        if not actor:
            raise OutboxError("rejected_by is required")
        safe_reason = redact_text(str(reason or "rejected_by_operator"))[:500]
        now = utc_now()
        results: list[OutboxRecord] = []
        with self.store.transaction() as connection:
            validated: list[OutboxRecord] = []
            for item in items:
                oid = str(item.get("outbox_id") or "").strip()
                exp_digest = str(item.get("expected_args_digest") or "").strip()
                row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (oid,)).fetchone()
                if row is None:
                    raise OutboxError(f"unknown outbox intent in batch: {oid}")
                rec = OutboxRecord.from_row(row)
                if rec.status is not OutboxStatus.AWAITING_APPROVAL:
                    raise OutboxError(f"outbox intent {oid} is {rec.status.value}, not AWAITING_APPROVAL")
                if not exp_digest or rec.args_digest != exp_digest:
                    raise OutboxError(f"outbox intent {oid} args_digest mismatch")
                validated.append(rec)
            for rec in validated:
                connection.execute(
                    "UPDATE tool_outbox SET status = ?, error = ?, updated_at = ? WHERE outbox_id = ?",
                    (OutboxStatus.REJECTED.value, safe_reason, now, rec.outbox_id),
                )
                self._append_outbox_event(
                    connection,
                    outbox_id=rec.outbox_id,
                    session_id=rec.session_id,
                    event_type="ToolActionRejected",
                    actor=actor,
                    payload={
                        "outbox_id": rec.outbox_id,
                        "manifest_digest": actual_digest,
                        "batch": True,
                        "reason": safe_reason,
                    },
                )
                updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (rec.outbox_id,)).fetchone()
                results.append(OutboxRecord.from_row(updated))
        return results

    def reconcile_outcome(
        self,
        outbox_id: str,
        *,
        outcome: str,
        actor: str,
        note: str = "",
        confirm_restored: bool = False,
    ) -> OutboxRecord:
        """Human three-state reconciliation (`EXECUTED` | `FAILED` | `REAPPROVE`) without auto-replay."""
        norm_outcome = str(outcome or "").strip().upper()
        if norm_outcome not in {"EXECUTED", "FAILED", "REAPPROVE"}:
            raise OutboxError(f"invalid reconcile outcome {outcome!r}; expected EXECUTED, FAILED, or REAPPROVE")
        safe_actor = redact_text(str(actor or "").strip()) or "owner"
        safe_note = redact_text(str(note or ""))[:400]
        now = utc_now()
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            rec = OutboxRecord.from_row(row)
            is_unknown_failed = rec.status is OutboxStatus.FAILED and str(rec.error or "").startswith("outcome_unknown:")
            is_restored_failed = rec.status is OutboxStatus.FAILED and str(rec.error or "").startswith("restored_from_backup:")
            is_pending = rec.status is OutboxStatus.PENDING
            if not (is_unknown_failed or is_restored_failed or is_pending):
                raise OutboxError(f"outbox intent {outbox_id} is {rec.status.value} (error={rec.error[:40]!r}); cannot reconcile")
            if rec.error.startswith("restored_from_backup:") and norm_outcome in {"EXECUTED", "REAPPROVE"} and not confirm_restored:
                raise OutboxError("confirm_restored=True required to reconcile restored backup action")

            if norm_outcome == "EXECUTED":
                connection.execute(
                    "UPDATE tool_outbox SET status = ?, error = '', executed_at = ?, updated_at = ? WHERE outbox_id = ?",
                    (OutboxStatus.EXECUTED.value, now, now, outbox_id),
                )
            elif norm_outcome == "FAILED":
                err_msg = f"reconciled_failed: {safe_note}" if safe_note else "reconciled_failed"
                connection.execute(
                    "UPDATE tool_outbox SET status = ?, error = ?, updated_at = ? WHERE outbox_id = ?",
                    (OutboxStatus.FAILED.value, err_msg[:500], now, outbox_id),
                )
            else:  # REAPPROVE
                err_msg = f"reapprove_requested: {safe_note}" if safe_note else "reapprove_requested"
                connection.execute(
                    "UPDATE tool_outbox SET status = ?, approval_id = '', error = ?, updated_at = ? WHERE outbox_id = ?",
                    (OutboxStatus.AWAITING_APPROVAL.value, err_msg[:500], now, outbox_id),
                )

            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=rec.session_id,
                event_type="AuditNote",
                actor=safe_actor,
                payload={
                    "kind": "outbox_reconciled",
                    "outbox_id": outbox_id,
                    "reconciled_outcome": norm_outcome,
                    "previous_status": rec.status.value,
                    "note": safe_note,
                    "auto_replayed": False,
                },
            )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def reject(self, outbox_id: str, *, reason: str, actor: str = "owner") -> OutboxRecord:
        """Permanently reject an AWAITING_APPROVAL intent."""
        now = utc_now()
        safe_reason = redact_text(reason)[:500]
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            if record.status is not OutboxStatus.AWAITING_APPROVAL:
                raise OutboxError(f"outbox intent {outbox_id} is {record.status.value}, cannot reject")
            connection.execute(
                """
                UPDATE tool_outbox
                SET status = ?, error = ?, updated_at = ?
                WHERE outbox_id = ?
                """,
                (OutboxStatus.REJECTED.value, safe_reason, now, outbox_id),
            )
            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=record.session_id,
                event_type="ToolActionRejected",
                actor=actor,
                payload={"outbox_id": outbox_id, "reason": safe_reason},
            )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def cancel_for_mission_cancellation(
        self,
        outbox_id: str,
        *,
        reason: str,
        actor: str = "owner",
    ) -> OutboxRecord:
        """Atomically settle an `AWAITING_APPROVAL` or `PENDING` outbox row when its mission is cancelled (`P1.2`).

        - `AWAITING_APPROVAL`: transitions to `REJECTED`.
        - `PENDING` before `mark_execution_started` (`APPROVED_DISPATCHING`): transitions to `REJECTED`.
        - `PENDING` after `mark_execution_started` (`EXECUTING`): transitions to `FAILED` (`outcome_unknown:`)
          so an already-dispatched real-world side effect is never falsely reported as cleanly cancelled.
        - Already terminal (`EXECUTED`/`REJECTED`/`FAILED`): returned unchanged (idempotent).
        """
        now = utc_now()
        safe_reason = redact_text(reason)[:500]
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            if record.status in {OutboxStatus.EXECUTED, OutboxStatus.REJECTED, OutboxStatus.FAILED}:
                return record
            if record.status is OutboxStatus.PENDING and self._has_execution_started_in_conn(
                connection,
                outbox_id,
                approval_id=record.approval_id,
            ):
                unknown_err = f"outcome_unknown:mission_cancelled_while_executing:{safe_reason}"[:500]
                connection.execute(
                    """
                    UPDATE tool_outbox
                    SET status = ?, error = ?, updated_at = ?
                    WHERE outbox_id = ? AND status = 'PENDING'
                    """,
                    (OutboxStatus.FAILED.value, unknown_err, now, outbox_id),
                )
                self._append_outbox_event(
                    connection,
                    outbox_id=outbox_id,
                    session_id=record.session_id,
                    event_type="AuditNote",
                    actor=actor,
                    payload={"kind": "outbox_outcome_unknown", "outbox_id": outbox_id, "approval_id": record.approval_id, "reason": unknown_err},
                )
            else:
                connection.execute(
                    """
                    UPDATE tool_outbox
                    SET status = ?, error = ?, updated_at = ?
                    WHERE outbox_id = ? AND status IN ('AWAITING_APPROVAL', 'PENDING')
                    """,
                    (OutboxStatus.REJECTED.value, safe_reason, now, outbox_id),
                )
                self._append_outbox_event(
                    connection,
                    outbox_id=outbox_id,
                    session_id=record.session_id,
                    event_type="ToolActionRejected",
                    actor=actor,
                    payload={"outbox_id": outbox_id, "previous_status": record.status.value, "reason": safe_reason},
                )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def record_outcome(self, outbox_id: str, result: ToolResult) -> OutboxRecord:
        """Persist the deduplicated redacted result and finalize the outbox row."""
        now = utc_now()
        blob_ref = self.blob_store.put_json(result.to_dict(), redact_secrets=True)
        final_status = OutboxStatus.EXECUTED if result.ok else OutboxStatus.FAILED
        safe_error = redact_text(result.error)[:1000] if result.error else ""
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise OutboxError(f"unknown outbox intent: {outbox_id}")
            record = OutboxRecord.from_row(row)
            settled_after_cancel = (
                record.status is OutboxStatus.FAILED
                and record.error.startswith("outcome_unknown:mission_cancelled_while_executing:")
            )
            if record.status is not OutboxStatus.PENDING and not settled_after_cancel:
                raise OutboxError(f"outbox intent {outbox_id} is {record.status.value}, cannot finalize")
            self._record_blob_row(connection, blob_ref, now)
            connection.execute(
                """
                UPDATE tool_outbox
                SET status = ?, result_blob_sha256 = ?, error = ?,
                    executed_at = ?, updated_at = ?
                WHERE outbox_id = ?
                """,
                (final_status.value, blob_ref.sha256, safe_error, now, now, outbox_id),
            )
            self._append_outbox_event(
                connection,
                outbox_id=outbox_id,
                session_id=record.session_id,
                event_type="ToolActionExecuted" if result.ok else "ToolActionFailed",
                actor="harness.outbox",
                payload={
                    "outbox_id": outbox_id,
                    "tool_name": record.tool_name,
                    "status": final_status.value,
                    "result_blob_sha256": blob_ref.sha256,
                    "deduplicated": blob_ref.deduplicated,
                    "settled_after_mission_cancellation": settled_after_cancel,
                    "error": safe_error,
                },
            )
            updated = connection.execute("SELECT * FROM tool_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
            return OutboxRecord.from_row(updated)

    def reconcile_orphaned_pending(
        self,
        *,
        active_mission_ids: tuple[str, ...] | set[str] | list[str] = (),
        mission_id: str = "",
        actor: str = "startup_reconcile",
    ) -> list[dict[str, Any]]:
        """Authoritative crash/restart recovery for any `PENDING` outbox rows left by a dead process.

        - `EXECUTING` (already crossed `mark_execution_started`): transitions to `FAILED` with
          `outcome_unknown:` (`execution_phase == 'OUTCOME_UNKNOWN'`) — NEVER silently re-executes.
        - `APPROVED_DISPATCHING` (approved, died before execution started): safely releases back to
          `AWAITING_APPROVAL` so the user can approve again without losing pending call arguments.
        - `PREPARING` (unapproved L2 intent died before starting): marks `FAILED` so the
          idempotency key is not permanently locked in `PENDING`.
        """
        skip_missions = {str(m) for m in active_mission_ids if m}
        clean_mid = str(mission_id or "").strip()
        if clean_mid:
            rows = self.store.connection.execute(
                "SELECT * FROM tool_outbox WHERE status = ? AND mission_id = ? ORDER BY created_at ASC",
                (OutboxStatus.PENDING.value, clean_mid),
            ).fetchall()
        else:
            rows = self.store.connection.execute(
                "SELECT * FROM tool_outbox WHERE status = ? ORDER BY created_at ASC",
                (OutboxStatus.PENDING.value,),
            ).fetchall()
        reconciled: list[dict[str, Any]] = []
        for row in rows:
            record = OutboxRecord.from_row(row)
            if record.mission_id and record.mission_id in skip_missions:
                continue
            prev_phase = self.execution_phase(record)
            if prev_phase == "EXECUTING":
                updated = self.release_to_awaiting(
                    record.outbox_id,
                    reason="process_restarted_during_execution",
                    actor=actor,
                )
            elif prev_phase == "APPROVED_DISPATCHING":
                # Proven v0.7+ tracked approval that died strictly before execution started.
                updated = self.release_to_awaiting(
                    record.outbox_id,
                    reason="process_restarted_before_execution",
                    actor=actor,
                )
            elif record.approval_id:
                # Legacy v0.6.2 (or untracked) PENDING approval: absence of start event != unexecuted.
                updated = self.mark_outcome_unknown(
                    record.outbox_id,
                    reason="legacy_pending_action_reconcile_required",
                    actor=actor,
                )
            else:
                updated = self.mark_outcome_unknown(
                    record.outbox_id,
                    reason="process_restarted_untracked_pending",
                    actor=actor,
                )
            reconciled.append(
                {
                    "outbox_id": updated.outbox_id,
                    "mission_id": updated.mission_id,
                    "previous_phase": prev_phase,
                    "new_status": updated.status.value,
                    "new_phase": self.execution_phase(updated),
                }
            )
        return reconciled
