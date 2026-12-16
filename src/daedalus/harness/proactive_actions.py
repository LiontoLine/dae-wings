# ruff: noqa: RUF001
"""Unified backend Proactive Action Engine, Commitment Tracker & Delivery-Verified Reminders.

Implements:
- Lightweight `commitments` SQLite table (inside `EventStore`) separating open tasks
  with deadlines & checklists from long-term `PersonalMemoryStore` facts.
- Persistent one-shot & retryable reminder state machine:
  `scheduled -> dispatching -> delivered | retryable | unavailable | unknown | attention | cancelled`.
- `action_feedback` exponential cooldowns + `action_executions` idempotency guard.
- Zero-LLM deterministic `evaluate_opportunities()` emitting `0..2` high-confidence actions
  across four initial types: `create_reminder`, `create_checklist`, `recall_shares`, `confirm_preference`.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from daedalus.domain.canonical import sha256_hex
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.commitment_parser import (
    PURE_QA_RE,
    extract_commitment_candidate,
    extract_commitment_candidates,
    format_utc,
    parse_iso_utc,
)
from daedalus.harness.contracts import MemoryLayer
from daedalus.harness.triggers import detect_local_timezone_name
from daedalus.infrastructure.store.event_store import EventStore

COMMITMENT_STATUSES = frozenset({"pending", "completed", "dismissed"})
REMINDER_STATUSES = frozenset(
    {
        "",
        "scheduled",
        "dispatching",
        "delivered",
        "retryable",
        "unavailable",
        "unknown",
        "attention",
        "cancelled",
    }
)
REMINDER_OUTCOMES = frozenset({"delivered", "retryable", "unavailable", "attention"})
ACTION_TYPES = frozenset(
    {"create_reminder", "create_checklist", "recall_shares", "confirm_preference"}
)

_EXPLICIT_SHARE_RECALL_RE = re.compile(r"(收藏|分享|攻略|笔记|之前存|上次发|回捞)")
_MAX_REMINDER_ATTEMPTS = 3


class ProactiveActionError(DaedalusError):
    code = "proactive_action_error"


@dataclass(frozen=True, slots=True)
class CommitmentRecord:
    """User-facing open commitment with optional checklist and delivery-tracked reminder."""

    commitment_id: str
    title: str
    due_at: str
    checklist: tuple[str, ...]
    status: str
    reminder_at: str
    reminder_status: str
    reminder_fired_at: str
    source_ref: str
    source_excerpt: str
    mission_id: str
    created_at: str
    updated_at: str
    reminder_attempt_count: int = 0
    reminder_last_error: str = ""
    reminder_next_retry_at: str = ""

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> CommitmentRecord:
        try:
            raw_list = json.loads(str(row["checklist_json"] or "[]"))
        except json.JSONDecodeError:
            raw_list = []
        items = (
            tuple(str(x).strip() for x in raw_list if str(x).strip())
            if isinstance(raw_list, list)
            else ()
        )
        keys = set(row.keys())
        return cls(
            commitment_id=str(row["commitment_id"]),
            title=str(row["title"]),
            due_at=str(row["due_at"]),
            checklist=items,
            status=str(row["status"]),
            reminder_at=str(row["reminder_at"]),
            reminder_status=str(row["reminder_status"]),
            reminder_fired_at=str(row["reminder_fired_at"]),
            source_ref=str(row["source_ref"]),
            source_excerpt=str(row["source_excerpt"]),
            mission_id=str(row["mission_id"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            reminder_attempt_count=int(row["reminder_attempt_count"] or 0)
            if "reminder_attempt_count" in keys
            else 0,
            reminder_last_error=str(row["reminder_last_error"] or "")
            if "reminder_last_error" in keys
            else "",
            reminder_next_retry_at=str(row["reminder_next_retry_at"] or "")
            if "reminder_next_retry_at" in keys
            else "",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "commitment_id": self.commitment_id,
            "title": self.title,
            "due_at": self.due_at,
            "checklist": list(self.checklist),
            "status": self.status,
            "reminder_at": self.reminder_at,
            "reminder_status": self.reminder_status,
            "reminder_fired_at": self.reminder_fired_at,
            "reminder_attempt_count": self.reminder_attempt_count,
            "reminder_last_error": self.reminder_last_error,
            "reminder_next_retry_at": self.reminder_next_retry_at,
            "source_ref": self.source_ref,
            "source_excerpt": self.source_excerpt,
            "mission_id": self.mission_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class ProactiveActionEngine:
    """Backend Commitment store, persistent cooldowns, idempotency & deterministic action recommender."""

    def __init__(self, store: EventStore, *, timezone_name: str = "") -> None:
        self.store = store
        self.timezone_name = timezone_name or detect_local_timezone_name()
        self._ensure_tables()

    def _ensure_tables(self) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS commitments (
                    commitment_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    due_at TEXT NOT NULL DEFAULT '',
                    checklist_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'pending',
                    reminder_at TEXT NOT NULL DEFAULT '',
                    reminder_status TEXT NOT NULL DEFAULT '',
                    reminder_fired_at TEXT NOT NULL DEFAULT '',
                    reminder_attempt_count INTEGER NOT NULL DEFAULT 0,
                    reminder_last_error TEXT NOT NULL DEFAULT '',
                    reminder_next_retry_at TEXT NOT NULL DEFAULT '',
                    source_ref TEXT NOT NULL DEFAULT '',
                    source_excerpt TEXT NOT NULL DEFAULT '',
                    mission_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cols = {
                str(r[1])
                for r in conn.execute("PRAGMA table_info(commitments)").fetchall()
            }
            for col_name, col_ddl in (
                ("reminder_attempt_count", "INTEGER NOT NULL DEFAULT 0"),
                ("reminder_last_error", "TEXT NOT NULL DEFAULT ''"),
                ("reminder_next_retry_at", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE commitments ADD COLUMN {col_name} {col_ddl}")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_commitments_status ON commitments (status, due_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_commitments_reminder ON commitments (reminder_status, reminder_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS action_feedback (
                    action_key TEXT PRIMARY KEY,
                    action_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    dismiss_count INTEGER NOT NULL DEFAULT 0,
                    cooldown_until TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS action_executions (
                    action_key TEXT PRIMARY KEY,
                    action_type TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    # ------------------------------------------------------------ Commitments & Reminders
    def create_commitment(
        self,
        *,
        title: str,
        due_at: str = "",
        checklist: Sequence[str] = (),
        reminder_at: str = "",
        source_ref: str = "",
        source_excerpt: str = "",
        mission_id: str = "",
    ) -> CommitmentRecord:
        clean_title = str(title or "").strip()[:120]
        if not clean_title:
            raise ProactiveActionError("commitment title must be non-empty")
        clean_due = ""
        if str(due_at or "").strip():
            parsed_due = parse_iso_utc(due_at)
            if parsed_due is None:
                raise ProactiveActionError(f"invalid due_at timestamp: {due_at!r}")
            clean_due = format_utc(parsed_due)

        clean_rem = ""
        rem_status = ""
        if str(reminder_at or "").strip():
            parsed_rem = parse_iso_utc(reminder_at)
            if parsed_rem is None:
                raise ProactiveActionError(f"invalid reminder_at timestamp: {reminder_at!r}")
            clean_rem = format_utc(parsed_rem)
            rem_status = "scheduled"

        clean_list = [str(x).strip()[:80] for x in checklist if str(x).strip()][:16]
        now = utc_now()
        cid = new_id("cmt")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO commitments (
                    commitment_id, title, due_at, checklist_json, status,
                    reminder_at, reminder_status, reminder_fired_at,
                    reminder_attempt_count, reminder_last_error, reminder_next_retry_at,
                    source_ref, source_excerpt, mission_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'pending', ?, ?, '', 0, '', '', ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    clean_title,
                    clean_due,
                    json.dumps(clean_list, ensure_ascii=False),
                    clean_rem,
                    rem_status,
                    str(source_ref or "").strip()[:240],
                    str(source_excerpt or "").strip()[:400],
                    str(mission_id or "").strip()[:120],
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM commitments WHERE commitment_id = ?",
                (cid,),
            ).fetchone()
            assert row is not None
            return CommitmentRecord.from_row(row)

    def get_commitment(self, commitment_id: str) -> CommitmentRecord | None:
        row = self.store.connection.execute(
            "SELECT * FROM commitments WHERE commitment_id = ?",
            (commitment_id,),
        ).fetchone()
        return CommitmentRecord.from_row(row) if row is not None else None

    def list_commitments(
        self,
        *,
        status: str = "",
        mission_id: str = "",
        limit: int = 50,
    ) -> list[CommitmentRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status.strip():
            st = status.strip().lower()
            if st not in COMMITMENT_STATUSES:
                raise ProactiveActionError(f"unsupported commitment status: {status!r}")
            clauses.append("status = ?")
            params.append(st)
        if mission_id.strip():
            clauses.append("mission_id = ?")
            params.append(mission_id.strip())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.connection.execute(
            f"SELECT * FROM commitments {where} ORDER BY created_at DESC LIMIT ?",
            [*params, min(max(1, int(limit)), 200)],
        ).fetchall()
        return [CommitmentRecord.from_row(r) for r in rows]

    def has_active_reminders(self) -> bool:
        """True iff any pending commitment has an active scheduled or retryable reminder."""
        row = self.store.connection.execute(
            """
            SELECT 1 FROM commitments
            WHERE status = 'pending'
              AND reminder_status IN ('scheduled', 'retryable')
              AND reminder_at != ''
            LIMIT 1
            """
        ).fetchone()
        return row is not None

    def update_commitment(
        self,
        commitment_id: str,
        *,
        status: str | None = None,
        checklist: Sequence[str] | None = None,
        reminder_at: str | None = None,
    ) -> CommitmentRecord:
        existing = self.get_commitment(commitment_id)
        if existing is None:
            raise ProactiveActionError(f"unknown commitment_id: {commitment_id!r}")
        next_status = existing.status
        next_rem_at = existing.reminder_at
        next_rem_status = existing.reminder_status
        next_attempts = existing.reminder_attempt_count
        next_error = existing.reminder_last_error
        next_retry = existing.reminder_next_retry_at
        next_list = list(existing.checklist)

        if status is not None:
            st = str(status).strip().lower()
            if st not in COMMITMENT_STATUSES:
                raise ProactiveActionError(f"unsupported commitment status: {status!r}")
            next_status = st
            if st in {"completed", "dismissed"} and next_rem_status in {
                "scheduled",
                "retryable",
                "dispatching",
            }:
                next_rem_status = "cancelled"
                next_retry = ""
        if checklist is not None:
            next_list = [str(x).strip()[:80] for x in checklist if str(x).strip()][:16]
        if reminder_at is not None:
            if str(reminder_at).strip():
                parsed = parse_iso_utc(reminder_at)
                if parsed is None:
                    raise ProactiveActionError(f"invalid reminder_at timestamp: {reminder_at!r}")
                next_rem_at = format_utc(parsed)
                next_rem_status = "scheduled"
                next_attempts = 0
                next_error = ""
                next_retry = ""
            else:
                next_rem_at = ""
                next_rem_status = (
                    "cancelled"
                    if existing.reminder_status in {"scheduled", "retryable"}
                    else ""
                )
                next_retry = ""

        now = utc_now()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE commitments
                SET status = ?, checklist_json = ?, reminder_at = ?, reminder_status = ?,
                    reminder_attempt_count = ?, reminder_last_error = ?, reminder_next_retry_at = ?,
                    updated_at = ?
                WHERE commitment_id = ?
                """,
                (
                    next_status,
                    json.dumps(next_list, ensure_ascii=False),
                    next_rem_at,
                    next_rem_status,
                    next_attempts,
                    next_error,
                    next_retry,
                    now,
                    commitment_id,
                ),
            )
            row = conn.execute(
                "SELECT * FROM commitments WHERE commitment_id = ?",
                (commitment_id,),
            ).fetchone()
            assert row is not None
            return CommitmentRecord.from_row(row)

    def schedule_reminder(self, commitment_id: str, reminder_at: str) -> CommitmentRecord:
        return self.update_commitment(commitment_id, reminder_at=reminder_at)

    def claim_due_reminders(self, now_dt: datetime | None = None) -> list[CommitmentRecord]:
        """Atomically claim due reminders into `dispatching` (never pre-marking delivered)."""
        eff_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)
        now_iso = format_utc(eff_now)
        claimed: list[CommitmentRecord] = []
        with self.store.transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM commitments
                WHERE status = 'pending'
                  AND (
                    (reminder_status = 'scheduled' AND reminder_at != '' AND reminder_at <= ?)
                    OR
                    (reminder_status = 'retryable' AND reminder_next_retry_at != '' AND reminder_next_retry_at <= ?)
                  )
                ORDER BY reminder_at ASC
                LIMIT 20
                """,
                (now_iso, now_iso),
            ).fetchall()
            for r in rows:
                cid = str(r["commitment_id"])
                cur = conn.execute(
                    """
                    UPDATE commitments
                    SET reminder_status = 'dispatching',
                        reminder_attempt_count = reminder_attempt_count + 1,
                        updated_at = ?
                    WHERE commitment_id = ?
                      AND status = 'pending'
                      AND reminder_status IN ('scheduled', 'retryable')
                    """,
                    (now_iso, cid),
                )
                if cur.rowcount == 1:
                    updated = conn.execute(
                        "SELECT * FROM commitments WHERE commitment_id = ?",
                        (cid,),
                    ).fetchone()
                    if updated is not None:
                        claimed.append(CommitmentRecord.from_row(updated))
        return claimed

    def record_reminder_outcome(
        self,
        commitment_id: str,
        *,
        outcome: str,
        error: str = "",
        now_dt: datetime | None = None,
    ) -> CommitmentRecord | None:
        """Finalize a dispatching reminder from real notification channel receipts."""
        clean_outcome = str(outcome or "").strip().lower()
        if clean_outcome not in REMINDER_OUTCOMES:
            raise ProactiveActionError(f"unsupported reminder outcome: {outcome!r}")
        eff_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)
        now_iso = format_utc(eff_now)
        clean_err = str(error or "").strip()[:240]

        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM commitments WHERE commitment_id = ?",
                (commitment_id,),
            ).fetchone()
            if row is None:
                return None
            attempts = int(row["reminder_attempt_count"] or 0)
            if clean_outcome == "delivered":
                next_status = "delivered"
                fired_at = now_iso
                next_err = ""
                next_retry = ""
            elif clean_outcome == "retryable":
                fired_at = str(row["reminder_fired_at"] or "")
                next_err = clean_err or "notification_delivery_failed"
                if attempts >= _MAX_REMINDER_ATTEMPTS:
                    next_status = "attention"
                    next_retry = ""
                else:
                    next_status = "retryable"
                    backoff_sec = 60 if attempts <= 1 else 300
                    next_retry = format_utc(eff_now + timedelta(seconds=backoff_sec))
            elif clean_outcome == "unavailable":
                next_status = "unavailable"
                fired_at = ""
                next_err = clean_err or "no_enabled_channel"
                next_retry = ""
            else:
                next_status = "attention"
                fired_at = ""
                next_err = clean_err or "reminder_attention_required"
                next_retry = ""

            conn.execute(
                """
                UPDATE commitments
                SET reminder_status = ?,
                    reminder_fired_at = ?,
                    reminder_last_error = ?,
                    reminder_next_retry_at = ?,
                    updated_at = ?
                WHERE commitment_id = ?
                """,
                (next_status, fired_at, next_err, next_retry, now_iso, commitment_id),
            )
            updated = conn.execute(
                "SELECT * FROM commitments WHERE commitment_id = ?",
                (commitment_id,),
            ).fetchone()
            return CommitmentRecord.from_row(updated) if updated is not None else None

    def reconcile_orphaned_dispatching_reminders(self) -> list[str]:
        """Recover crash-interrupted `dispatching` reminders to `unknown` so nothing silently drops."""
        now_iso = utc_now()
        with self.store.transaction() as conn:
            rows = conn.execute(
                "SELECT commitment_id FROM commitments WHERE reminder_status = 'dispatching'"
            ).fetchall()
            if not rows:
                return []
            ids = [str(r["commitment_id"]) for r in rows]
            conn.execute(
                """
                UPDATE commitments
                SET reminder_status = 'unknown',
                    reminder_last_error = 'process_restarted_while_dispatching',
                    updated_at = ?
                WHERE reminder_status = 'dispatching'
                """,
                (now_iso,),
            )
            return ids

    def render_ics(self, commitment_id: str) -> str:
        """Render a standard RFC 5545 iCalendar `.ics` payload as deterministic fallback/export."""
        rec = self.get_commitment(commitment_id)
        if rec is None:
            raise ProactiveActionError(f"unknown commitment_id: {commitment_id!r}")
        start_dt = parse_iso_utc(rec.due_at or rec.reminder_at) or datetime.now(UTC)
        end_dt = start_dt + timedelta(minutes=30)
        stamp = parse_iso_utc(rec.created_at) or datetime.now(UTC)

        def _ics_escape(val: str) -> str:
            return (
                str(val or "")
                .replace("\\", "\\\\")
                .replace("\n", "\\n")
                .replace(";", "\\;")
                .replace(",", "\\,")
            )

        desc_parts: list[str] = []
        if rec.checklist:
            desc_parts.append("材料清单：" + "、".join(rec.checklist))
        if rec.source_excerpt:
            desc_parts.append("原文摘要：" + rec.source_excerpt)
        lines = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Dae-Wings//Commitment Reminder//ZH",
            "BEGIN:VEVENT",
            f"UID:{rec.commitment_id}@dae-wings.local",
            f"DTSTAMP:{stamp.strftime('%Y%m%dT%H%M%SZ')}",
            f"DTSTART:{start_dt.strftime('%Y%m%dT%H%M%SZ')}",
            f"DTEND:{end_dt.strftime('%Y%m%dT%H%M%SZ')}",
            f"SUMMARY:{_ics_escape(rec.title)}",
            f"DESCRIPTION:{_ics_escape(' | '.join(desc_parts) or rec.title)}",
            "END:VEVENT",
            "END:VCALENDAR",
            "",
        ]
        return "\r\n".join(lines)

    # ------------------------------------------------------------ Action Feedback & Cooldown
    def is_in_cooldown(self, action_key: str, *, now_dt: datetime | None = None) -> bool:
        clean_key = str(action_key or "").strip()
        if not clean_key:
            return False
        row = self.store.connection.execute(
            "SELECT status, cooldown_until FROM action_feedback WHERE action_key = ?",
            (clean_key,),
        ).fetchone()
        if row is None or str(row["status"]) != "dismissed":
            return False
        until_dt = parse_iso_utc(str(row["cooldown_until"] or ""))
        if until_dt is None:
            return False
        eff_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)
        return eff_now < until_dt

    def record_dismiss(
        self,
        action_key: str,
        action_type: str,
        *,
        now_dt: datetime | None = None,
    ) -> dict[str, Any]:
        clean_key = str(action_key or "").strip()[:160]
        if not clean_key:
            raise ProactiveActionError("action_key must be non-empty")
        eff_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)
        now_iso = format_utc(eff_now)
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT dismiss_count FROM action_feedback WHERE action_key = ?",
                (clean_key,),
            ).fetchone()
            prev_cnt = int(row["dismiss_count"] or 0) if row is not None else 0
            next_cnt = prev_cnt + 1
            hours = 24 if next_cnt == 1 else (72 if next_cnt == 2 else 168)
            until_iso = format_utc(eff_now + timedelta(hours=hours))
            conn.execute(
                """
                INSERT INTO action_feedback (action_key, action_type, status, dismiss_count, cooldown_until, updated_at)
                VALUES (?, ?, 'dismissed', ?, ?, ?)
                ON CONFLICT(action_key) DO UPDATE SET
                    action_type = excluded.action_type,
                    status = 'dismissed',
                    dismiss_count = excluded.dismiss_count,
                    cooldown_until = excluded.cooldown_until,
                    updated_at = excluded.updated_at
                """,
                (clean_key, str(action_type or ""), next_cnt, until_iso, now_iso),
            )
        return {
            "action_key": clean_key,
            "action_type": action_type,
            "status": "dismissed",
            "dismiss_count": next_cnt,
            "cooldown_until": until_iso,
        }

    def record_accept(self, action_key: str, action_type: str) -> dict[str, Any]:
        clean_key = str(action_key or "").strip()[:160]
        if not clean_key:
            raise ProactiveActionError("action_key must be non-empty")
        now_iso = utc_now()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO action_feedback (action_key, action_type, status, dismiss_count, cooldown_until, updated_at)
                VALUES (?, ?, 'accepted', 0, '', ?)
                ON CONFLICT(action_key) DO UPDATE SET
                    action_type = excluded.action_type,
                    status = 'accepted',
                    cooldown_until = '',
                    updated_at = excluded.updated_at
                """,
                (clean_key, str(action_type or ""), now_iso),
            )
        return {"action_key": clean_key, "action_type": action_type, "status": "accepted"}

    # ------------------------------------------------------------ Deterministic Opportunity Engine
    def evaluate_opportunities(
        self,
        runtime: Any,
        *,
        mission_id: str = "",
        message: str = "",
        answer: str = "",
        limit: int = 2,
        now_dt: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Zero-LLM opportunity detector yielding `0..2` actionable next steps (silent when unneeded)."""
        eff_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)
        cap = max(0, min(int(limit), 2))
        if cap == 0:
            return []

        msg_clean = str(message or "").strip()
        ans_clean = str(answer or "").strip()
        cands = extract_commitment_candidates(
            msg_clean or ans_clean,
            now_dt=eff_now,
            timezone_name=self.timezone_name,
        )
        pending_cmts = self.list_commitments(status="pending", limit=40)
        suggestions: list[tuple[int, dict[str, Any]]] = []

        # Tier 1 & Tier 2: extracted deadlines & checklists
        for idx, cand in enumerate(cands[:2]):
            if cand.get("due_at"):
                due_dt = parse_iso_utc(cand["due_at"])
                rem_dt = (
                    due_dt - timedelta(hours=24)
                    if due_dt is not None and (due_dt - timedelta(hours=24)) > eff_now
                    else due_dt
                )
                rem_iso = format_utc(rem_dt) if rem_dt is not None else cand["due_at"]
                already_rem = any(
                    c.title == cand["title"]
                    and c.due_at == cand["due_at"]
                    and c.reminder_status in {"scheduled", "dispatching", "delivered"}
                    for c in pending_cmts
                )
                key_rem = f"create_reminder:{cand['title']}:{cand['due_at']}"
                if not already_rem and not self.is_in_cooldown(key_rem, now_dt=eff_now):
                    ambig_note = "（时间较宽泛，可微调确认）" if cand.get("time_ambiguous") else ""
                    suggestions.append(
                        (
                            100 - idx,
                            {
                                "action_key": key_rem,
                                "action_type": "create_reminder",
                                "label": "提前一天提醒我" if rem_dt != due_dt else "到点提醒我",
                                "title": cand["title"],
                                "summary": f"截止 {cand['due_local_label'] or cand['due_at']}{ambig_note}",
                                "payload": {
                                    "title": cand["title"],
                                    "due_at": cand["due_at"],
                                    "reminder_at": rem_iso,
                                    "checklist": list(cand["checklist"]),
                                    "source_excerpt": cand["source_excerpt"],
                                    "time_ambiguous": bool(cand.get("time_ambiguous")),
                                    "mission_id": mission_id,
                                },
                            },
                        )
                    )

            if cand.get("checklist"):
                already_cmt = any(
                    c.title == cand["title"] and c.due_at == cand["due_at"]
                    for c in pending_cmts
                )
                key_chk = f"create_checklist:{cand['title']}:{cand['due_at']}"
                if not already_cmt and not self.is_in_cooldown(key_chk, now_dt=eff_now):
                    suggestions.append(
                        (
                            90 - idx,
                            {
                                "action_key": key_chk,
                                "action_type": "create_checklist",
                                "label": "保存材料清单",
                                "title": cand["title"],
                                "summary": "包含：" + "、".join(cand["checklist"][:4]),
                                "payload": {
                                    "title": cand["title"],
                                    "due_at": cand["due_at"],
                                    "checklist": list(cand["checklist"]),
                                    "source_excerpt": cand["source_excerpt"],
                                    "mission_id": mission_id,
                                },
                            },
                        )
                    )

        # Pure knowledge/encyclopedia Q&A stays silent unless explicit share recall was asked.
        is_pure_qa = bool(
            not cands
            and PURE_QA_RE.search(msg_clean)
            and not _EXPLICIT_SHARE_RECALL_RE.search(msg_clean)
        )
        if not is_pure_qa:
            primary_title = cands[0]["title"] if cands else ""
            query_for_shares = msg_clean or primary_title
            shares_store = getattr(runtime, "shares", None)
            if shares_store is not None and query_for_shares:
                hits = shares_store.search_relevant(query_for_shares, limit=5)
                if hits:
                    share_ids = [h.share_id for h in hits]
                    topic_lbl = hits[0].topic or hits[0].title or "相关内容"
                    key_shr = f"recall_shares:{topic_lbl}"
                    if not self.is_in_cooldown(key_shr, now_dt=eff_now):
                        suggestions.append(
                            (
                                80,
                                {
                                    "action_key": key_shr,
                                    "action_type": "recall_shares",
                                    "label": f"引用你之前存的 {len(hits)} 条相关记录",
                                    "title": f"发现 {len(hits)} 条历史收藏",
                                    "summary": "包括：" + "、".join(h.title or h.topic for h in hits[:3]),
                                    "payload": {
                                        "share_ids": share_ids,
                                        "query": query_for_shares[:120],
                                        "shares": [h.to_dict() for h in hits],
                                    },
                                },
                            )
                        )

        # Tier 4: Pending human preference confirmation (`confirm_preference`)
        mem_store = getattr(runtime, "memory", None)
        if mem_store is not None and not is_pure_qa:
            try:
                proposals = [
                    rec
                    for rec in mem_store.list_memories(
                        scopes=("global",),
                        layers=(MemoryLayer.PROCEDURAL,),
                        include_unverified=True,
                        include_tainted=False,
                        include_superseded=False,
                        limit=10,
                    )
                    if not rec.verified
                ]
            except Exception:  # noqa: BLE001
                proposals = []
            for prop in proposals[:1]:
                key_pref = f"confirm_preference:{prop.memory_id}"
                if not self.is_in_cooldown(key_pref, now_dt=eff_now):
                    suggestions.append(
                        (
                            70,
                            {
                                "action_key": key_pref,
                                "action_type": "confirm_preference",
                                "label": "确认记住这条偏好",
                                "title": prop.memory_key or "个人偏好",
                                "summary": prop.content[:120],
                                "payload": {
                                    "memory_id": prop.memory_id,
                                    "memory_key": prop.memory_key,
                                    "content": prop.content,
                                },
                            },
                        )
                    )

        suggestions.sort(key=lambda pair: -pair[0])
        return [pair[1] for pair in suggestions[:cap]]

    def accept_action(
        self,
        runtime: Any,
        *,
        action_type: str,
        action_key: str = "",
        payload: dict[str, Any] | None = None,
        actor: str = "owner",
    ) -> dict[str, Any]:
        atype = str(action_type or "").strip()
        if atype not in ACTION_TYPES:
            raise ProactiveActionError(f"unsupported action_type: {action_type!r}")
        data = dict(payload or {})
        raw_key = str(action_key or "").strip()[:160]
        payload_digest = sha256_hex(
            json.dumps({"action_type": atype, "payload": data}, sort_keys=True, ensure_ascii=False).encode("utf-8")
        )

        # Idempotency replay guard for explicit action_key
        if raw_key:
            existing_exec = self.store.connection.execute(
                "SELECT payload_digest, result_json FROM action_executions WHERE action_key = ?",
                (raw_key,),
            ).fetchone()
            if existing_exec is not None and str(existing_exec["payload_digest"]) == payload_digest:
                try:
                    cached = json.loads(str(existing_exec["result_json"]))
                    if isinstance(cached, dict):
                        return {**cached, "idempotent_replay": True}
                except json.JSONDecodeError:
                    pass

        eff_key = raw_key or f"{atype}:{new_id('act')}"
        result: dict[str, Any]

        if atype == "create_checklist":
            title = str(data.get("title") or "待办事项")
            due_at = str(data.get("due_at") or "")
            existing = next(
                (
                    c
                    for c in self.list_commitments(status="pending", limit=40)
                    if c.title == title and c.due_at == due_at
                ),
                None,
            )
            if existing is not None:
                rec = existing
            else:
                rec = self.create_commitment(
                    title=title,
                    due_at=due_at,
                    checklist=list(data.get("checklist") or ()),
                    source_ref=str(data.get("source_ref") or ""),
                    source_excerpt=str(data.get("source_excerpt") or ""),
                    mission_id=str(data.get("mission_id") or ""),
                )
            self.record_accept(eff_key, atype)
            result = {"accepted": True, "action_type": atype, "commitment": rec.to_dict()}

        elif atype == "create_reminder":
            cid = str(data.get("commitment_id") or "").strip()
            rem_at = str(data.get("reminder_at") or data.get("due_at") or "").strip()
            if not rem_at:
                raise ProactiveActionError("create_reminder requires reminder_at or due_at")
            if cid:
                rec = self.schedule_reminder(cid, rem_at)
            else:
                # Match on BOTH title AND due_at so similarly named deadlines never overwrite each other!
                title = str(data.get("title") or "事项提醒")
                raw_due = str(data.get("due_at") or rem_at)
                parsed_due = parse_iso_utc(raw_due)
                norm_due = format_utc(parsed_due) if parsed_due is not None else raw_due
                existing = next(
                    (
                        c
                        for c in self.list_commitments(status="pending", limit=40)
                        if c.title == title and c.due_at == norm_due
                    ),
                    None,
                )
                if existing is not None:
                    rec = self.schedule_reminder(existing.commitment_id, rem_at)
                else:
                    rec = self.create_commitment(
                        title=title,
                        due_at=norm_due,
                        checklist=list(data.get("checklist") or ()),
                        reminder_at=rem_at,
                        source_ref=str(data.get("source_ref") or ""),
                        source_excerpt=str(data.get("source_excerpt") or ""),
                        mission_id=str(data.get("mission_id") or ""),
                    )
            self.record_accept(eff_key, atype)
            result = {
                "accepted": True,
                "action_type": atype,
                "commitment": rec.to_dict(),
                "ics": self.render_ics(rec.commitment_id),
            }

        elif atype == "recall_shares":
            shares_store = getattr(runtime, "shares", None)
            if shares_store is None:
                raise ProactiveActionError("share_inbox unavailable")
            raw_ids = [str(s).strip() for s in (data.get("share_ids") or ()) if str(s).strip()]
            if raw_ids:
                shares_store.mark_used(raw_ids)
                selected = [it.to_dict() for it in shares_store.get_shares_by_ids(raw_ids)]
            else:
                query = str(data.get("query") or "")
                hits = shares_store.search_relevant(query, limit=5)
                shares_store.mark_used([h.share_id for h in hits])
                selected = [h.to_dict() for h in hits]
            self.record_accept(eff_key, atype)
            result = {"accepted": True, "action_type": atype, "shares": selected}

        else:
            # Must go through DotsRuntime.confirm_memory so owner/identity checks apply uniformly!
            mem_id = str(data.get("memory_id") or "").strip()
            if not mem_id:
                raise ProactiveActionError("confirm_preference requires memory_id")
            confirmed = runtime.confirm_memory(mem_id, confirmed_by=actor or "owner")
            self.record_accept(eff_key, atype)
            result = {"accepted": True, "action_type": atype, "memory": confirmed.to_dict()}

        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO action_executions (action_key, action_type, payload_digest, result_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(action_key) DO UPDATE SET
                    action_type = excluded.action_type,
                    payload_digest = excluded.payload_digest,
                    result_json = excluded.result_json,
                    created_at = excluded.created_at
                """,
                (
                    eff_key,
                    atype,
                    payload_digest,
                    json.dumps(result, ensure_ascii=False),
                    utc_now(),
                ),
            )
        return result

    def dismiss_action(
        self,
        *,
        action_key: str,
        action_type: str,
        now_dt: datetime | None = None,
    ) -> dict[str, Any]:
        return self.record_dismiss(action_key, action_type, now_dt=now_dt)


__all__ = [
    "ACTION_TYPES",
    "COMMITMENT_STATUSES",
    "CommitmentRecord",
    "PURE_QA_RE",
    "ProactiveActionEngine",
    "ProactiveActionError",
    "REMINDER_OUTCOMES",
    "REMINDER_STATUSES",
    "extract_commitment_candidate",
    "extract_commitment_candidates",
]
