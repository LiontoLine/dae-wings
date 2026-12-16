# ruff: noqa: RUF001
"""Unified backend Proactive Action Engine, Commitment Tracker & One-Shot Reminders.

Implements:
- Lightweight `commitments` SQLite table (inside `EventStore`) separating open tasks
  with deadlines & checklists from long-term `PersonalMemoryStore` facts.
- Persistent one-shot reminders (`reminder_status`: `scheduled` -> `fired`) polled inside
  `TriggerDaemon.tick()` under exclusive writer-lock ownership + Kill Switch, plus `.ics` export.
- `action_feedback` persistence with exponential cooldown after user dismissals (24h/72h/168h).
- Zero-LLM deterministic `evaluate_opportunities()` emitting `0..2` high-confidence actions
  across four initial types: `create_reminder`, `create_checklist`, `recall_shares`, `confirm_preference`.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import MemoryLayer
from daedalus.harness.triggers import detect_local_timezone_name, resolve_tzinfo
from daedalus.infrastructure.store.event_store import EventStore

COMMITMENT_STATUSES = frozenset({"pending", "completed", "dismissed"})
REMINDER_STATUSES = frozenset({"", "scheduled", "fired", "cancelled"})
ACTION_TYPES = frozenset(
    {"create_reminder", "create_checklist", "recall_shares", "confirm_preference"}
)

_CN_NUM = {
    "零": 0,
    "一": 1,
    "二": 2,
    "两": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
    "十": 10,
    "十一": 11,
    "十二": 12,
}
_WEEKDAY_MAP = {"一": 0, "二": 1, "三": 2, "四": 3, "五": 4, "六": 5, "日": 6, "天": 6}

_DEADLINE_WEEKDAY_RE = re.compile(
    r"(?P<prefix>本|这|下)?周(?P<wd>[一二三四五六日天])\s*"
    r"(?P<period>上午|早上|清晨|中午|下午|傍晚|晚上)?\s*"
    r"(?:(?P<hour>\d{1,2}|十二|十一|十|[一二两三四五六七八九])(?:[:：](?P<minute>\d{2})|点(?P<half>半)?))?\s*(?:前|之前|截止)?"
)
_DEADLINE_REL_DAY_RE = re.compile(
    r"(?P<day>今天|明日|明天|后天)\s*"
    r"(?P<period>上午|早上|清晨|中午|下午|傍晚|晚上)?\s*"
    r"(?:(?P<hour>\d{1,2}|十二|十一|十|[一二两三四五六七八九])(?:[:：](?P<minute>\d{2})|点(?P<half>半)?))?\s*(?:前|之前|截止)?"
)
_DEADLINE_MONTH_DAY_RE = re.compile(
    r"(?:(?P<year>\d{4})年)?(?P<month>\d{1,2})月(?P<day>\d{1,2})[日号]\s*"
    r"(?P<period>上午|早上|清晨|中午|下午|傍晚|晚上)?\s*"
    r"(?:(?P<hour>\d{1,2}|十二|十一|十|[一二两三四五六七八九])(?:[:：](?P<minute>\d{2})|点(?P<half>半)?))?\s*(?:前|之前|截止)?"
)
_CHECKLIST_CLAUSE_RE = re.compile(
    r"(?:需要|需准备|需提供|请准备|准备|携带|附上|材料包括|材料有|清单)[:：]?\s*([^\n。！？；]+)"
)
_ACTION_TITLE_RE = re.compile(
    r"(?:请|记得|务必)?(?P<act>提交|交|完成|填报|办理|预约|参加|发送|核对|确认|报销|整理)"
    r"(?P<obj>[^\n，,。！？；:：]{1,28})"
)
_PURE_QA_RE = re.compile(
    r"(什么是|有什么区别|区别是什么|怎么理解|为什么叫|工作原理|介绍一下|"
    r"difference\s+between|what\s+is|how\s+does)",
    re.IGNORECASE,
)


class ProactiveActionError(DaedalusError):
    code = "proactive_action_error"


def _parse_iso_utc(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_hour_token(token: str | None, period: str | None) -> int:
    if not token:
        return 17 if period in {"下午", "傍晚"} else 18
    if token.isdigit():
        hr = int(token)
    else:
        hr = _CN_NUM.get(token, 9)
    if period in {"下午", "傍晚", "晚上"} and 1 <= hr <= 11:
        hr += 12
    elif period == "中午" and 1 <= hr <= 10:
        hr += 12
    return max(0, min(23, hr))


def _extract_deadline_utc(text: str, *, now_dt: datetime, tz: tzinfo) -> datetime | None:
    local_now = now_dt.astimezone(tz)
    m_wd = _DEADLINE_WEEKDAY_RE.search(text)
    if m_wd is not None:
        wd_idx = _WEEKDAY_MAP[m_wd.group("wd")]
        prefix = m_wd.group("prefix") or ""
        monday = local_now.date() - timedelta(days=local_now.date().weekday())
        target_date = monday + timedelta(days=wd_idx)
        if prefix == "下":
            target_date += timedelta(days=7)
        elif not prefix and target_date < local_now.date():
            target_date += timedelta(days=7)
        hr = _parse_hour_token(m_wd.group("hour"), m_wd.group("period"))
        mn = 30 if m_wd.group("half") else int(m_wd.group("minute") or 0)
        return datetime(
            target_date.year,
            target_date.month,
            target_date.day,
            hr,
            min(59, mn),
            0,
            tzinfo=tz,
        ).astimezone(UTC)

    m_rel = _DEADLINE_REL_DAY_RE.search(text)
    if m_rel is not None:
        delta = {"今天": 0, "明天": 1, "明日": 1, "后天": 2}[m_rel.group("day")]
        target_date = local_now.date() + timedelta(days=delta)
        hr = _parse_hour_token(m_rel.group("hour"), m_rel.group("period"))
        mn = 30 if m_rel.group("half") else int(m_rel.group("minute") or 0)
        return datetime(
            target_date.year,
            target_date.month,
            target_date.day,
            hr,
            min(59, mn),
            0,
            tzinfo=tz,
        ).astimezone(UTC)

    m_md = _DEADLINE_MONTH_DAY_RE.search(text)
    if m_md is not None:
        yr = int(m_md.group("year") or local_now.year)
        mo = max(1, min(12, int(m_md.group("month"))))
        dy = max(1, min(31, int(m_md.group("day"))))
        try:
            hr = _parse_hour_token(m_md.group("hour"), m_md.group("period"))
            mn = 30 if m_md.group("half") else int(m_md.group("minute") or 0)
            cand = datetime(yr, mo, dy, hr, min(59, mn), 0, tzinfo=tz)
        except ValueError:
            return None
        if not m_md.group("year") and cand < local_now - timedelta(days=30):
            try:
                cand = cand.replace(year=yr + 1)
            except ValueError:
                pass
        return cand.astimezone(UTC)

    return None


def _extract_checklist(text: str) -> list[str]:
    items: list[str] = []
    for m in _CHECKLIST_CLAUSE_RE.finditer(text or ""):
        chunk = m.group(1).strip()
        chunk = re.sub(r"(?:即可|别忘了|请知悉|谢谢|等)$", "", chunk).strip()
        for raw_part in re.split(r"[、,，+＋]|(?:\s+|[与及和])", chunk):
            part = re.sub(r"^(?:准备|携带|带上|提供|一份|一张|两张)", "", raw_part).strip()
            part = re.sub(r"(?:即可|等)$", "", part).strip()
            if 2 <= len(part) <= 40 and part not in items:
                items.append(part)
    return items[:8]


def _extract_title(text: str, checklist: Sequence[str]) -> str:
    m = _ACTION_TITLE_RE.search(text or "")
    if m is not None:
        act = m.group("act")
        if act == "交":
            act = "提交"
        obj = m.group("obj").strip()
        obj = re.sub(r"(?:即可|哦|吧)$", "", obj).strip()
        if obj:
            return f"{act}{obj}"[:60]
    first_line = str(text or "").strip().splitlines()[0] if str(text or "").strip() else ""
    if checklist:
        return f"准备：{checklist[0]}"[:60]
    return first_line[:48]


def extract_commitment_candidate(
    text: str,
    *,
    now_dt: datetime | None = None,
    timezone_name: str = "",
) -> dict[str, Any] | None:
    """Zero-LLM L0/L1 parser extracting deadline, checklist & concise commitment title."""
    clean = str(text or "").strip()
    if len(clean) < 6:
        return None
    tz = resolve_tzinfo(timezone_name or detect_local_timezone_name(), fallback=UTC)
    ref_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)

    due_dt = _extract_deadline_utc(clean, now_dt=ref_now, tz=tz)
    checklist = _extract_checklist(clean)

    if due_dt is None and not checklist:
        return None
    if _PURE_QA_RE.search(clean) and due_dt is None:
        return None

    title = _extract_title(clean, checklist)
    due_iso = _format_utc(due_dt) if due_dt is not None else ""
    due_local = due_dt.astimezone(tz).strftime("%Y-%m-%d %H:%M") if due_dt is not None else ""
    return {
        "title": title,
        "due_at": due_iso,
        "due_local_label": due_local,
        "checklist": checklist,
        "source_excerpt": clean[:240],
    }


@dataclass(frozen=True, slots=True)
class CommitmentRecord:
    """User-facing open commitment with optional checklist and persistent one-shot reminder."""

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

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> CommitmentRecord:
        try:
            raw_list = json.loads(str(row["checklist_json"] or "[]"))
        except json.JSONDecodeError:
            raw_list = []
        items = tuple(str(x).strip() for x in raw_list if str(x).strip()) if isinstance(raw_list, list) else ()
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
            "source_ref": self.source_ref,
            "source_excerpt": self.source_excerpt,
            "mission_id": self.mission_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class ProactiveActionEngine:
    """Backend Commitment store, persistent cooldowns & deterministic action recommender."""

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
                    source_ref TEXT NOT NULL DEFAULT '',
                    source_excerpt TEXT NOT NULL DEFAULT '',
                    mission_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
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
            parsed_due = _parse_iso_utc(due_at)
            if parsed_due is None:
                raise ProactiveActionError(f"invalid due_at timestamp: {due_at!r}")
            clean_due = _format_utc(parsed_due)

        clean_rem = ""
        rem_status = ""
        if str(reminder_at or "").strip():
            parsed_rem = _parse_iso_utc(reminder_at)
            if parsed_rem is None:
                raise ProactiveActionError(f"invalid reminder_at timestamp: {reminder_at!r}")
            clean_rem = _format_utc(parsed_rem)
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
                    source_ref, source_excerpt, mission_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'pending', ?, ?, '', ?, ?, ?, ?, ?)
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
        next_list = list(existing.checklist)

        if status is not None:
            st = str(status).strip().lower()
            if st not in COMMITMENT_STATUSES:
                raise ProactiveActionError(f"unsupported commitment status: {status!r}")
            next_status = st
            if st in {"completed", "dismissed"} and next_rem_status == "scheduled":
                next_rem_status = "cancelled"
        if checklist is not None:
            next_list = [str(x).strip()[:80] for x in checklist if str(x).strip()][:16]
        if reminder_at is not None:
            if str(reminder_at).strip():
                parsed = _parse_iso_utc(reminder_at)
                if parsed is None:
                    raise ProactiveActionError(f"invalid reminder_at timestamp: {reminder_at!r}")
                next_rem_at = _format_utc(parsed)
                next_rem_status = "scheduled"
            else:
                next_rem_at = ""
                next_rem_status = "cancelled" if existing.reminder_status == "scheduled" else ""

        now = utc_now()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE commitments
                SET status = ?, checklist_json = ?, reminder_at = ?, reminder_status = ?, updated_at = ?
                WHERE commitment_id = ?
                """,
                (
                    next_status,
                    json.dumps(next_list, ensure_ascii=False),
                    next_rem_at,
                    next_rem_status,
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
        """Atomically claim all due scheduled reminders (`scheduled` -> `fired`) so none refire."""
        eff_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)
        now_iso = _format_utc(eff_now)
        claimed: list[CommitmentRecord] = []
        with self.store.transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM commitments
                WHERE status = 'pending'
                  AND reminder_status = 'scheduled'
                  AND reminder_at != ''
                  AND reminder_at <= ?
                ORDER BY reminder_at ASC
                LIMIT 20
                """,
                (now_iso,),
            ).fetchall()
            for r in rows:
                cid = str(r["commitment_id"])
                cur = conn.execute(
                    """
                    UPDATE commitments
                    SET reminder_status = 'fired', reminder_fired_at = ?, updated_at = ?
                    WHERE commitment_id = ? AND status = 'pending' AND reminder_status = 'scheduled'
                    """,
                    (now_iso, now_iso, cid),
                )
                if cur.rowcount == 1:
                    updated = conn.execute(
                        "SELECT * FROM commitments WHERE commitment_id = ?",
                        (cid,),
                    ).fetchone()
                    if updated is not None:
                        claimed.append(CommitmentRecord.from_row(updated))
        return claimed

    def render_ics(self, commitment_id: str) -> str:
        """Render a standard RFC 5545 iCalendar `.ics` payload as deterministic fallback/export."""
        rec = self.get_commitment(commitment_id)
        if rec is None:
            raise ProactiveActionError(f"unknown commitment_id: {commitment_id!r}")
        start_dt = _parse_iso_utc(rec.due_at or rec.reminder_at) or datetime.now(UTC)
        end_dt = start_dt + timedelta(minutes=30)
        stamp = _parse_iso_utc(rec.created_at) or datetime.now(UTC)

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
        until_dt = _parse_iso_utc(str(row["cooldown_until"] or ""))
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
        now_iso = _format_utc(eff_now)
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT dismiss_count FROM action_feedback WHERE action_key = ?",
                (clean_key,),
            ).fetchone()
            prev_cnt = int(row["dismiss_count"] or 0) if row is not None else 0
            next_cnt = prev_cnt + 1
            hours = 24 if next_cnt == 1 else (72 if next_cnt == 2 else 168)
            until_iso = _format_utc(eff_now + timedelta(hours=hours))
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

        combined = "\n".join(p for p in (message.strip(), answer.strip()) if p).strip()
        cand = extract_commitment_candidate(
            message.strip() or combined,
            now_dt=eff_now,
            timezone_name=self.timezone_name,
        )
        pending_cmts = self.list_commitments(status="pending", limit=30)
        suggestions: list[tuple[int, dict[str, Any]]] = []

        # Tier 1: Deadline reminder (`create_reminder`)
        if cand is not None and cand.get("due_at"):
            due_dt = _parse_iso_utc(cand["due_at"])
            rem_dt = (
                due_dt - timedelta(hours=24)
                if due_dt is not None and (due_dt - timedelta(hours=24)) > eff_now
                else due_dt
            )
            rem_iso = _format_utc(rem_dt) if rem_dt is not None else cand["due_at"]
            already_rem = any(
                c.title == cand["title"] and c.due_at == cand["due_at"] and c.reminder_status == "scheduled"
                for c in pending_cmts
            )
            key_rem = f"create_reminder:{cand['title']}:{cand['due_at']}"
            if not already_rem and not self.is_in_cooldown(key_rem, now_dt=eff_now):
                suggestions.append(
                    (
                        100,
                        {
                            "action_key": key_rem,
                            "action_type": "create_reminder",
                            "label": "提前一天提醒我" if rem_dt != due_dt else "到点提醒我",
                            "title": cand["title"],
                            "summary": f"截止 {cand['due_local_label'] or cand['due_at']}，到时通过系统与任务回执提醒。",
                            "payload": {
                                "title": cand["title"],
                                "due_at": cand["due_at"],
                                "reminder_at": rem_iso,
                                "checklist": list(cand["checklist"]),
                                "source_excerpt": cand["source_excerpt"],
                                "mission_id": mission_id,
                            },
                        },
                    )
                )

        # Tier 2: Actionable checklist (`create_checklist`)
        if cand is not None and cand.get("checklist"):
            already_cmt = any(
                c.title == cand["title"] and c.due_at == cand["due_at"]
                for c in pending_cmts
            )
            key_chk = f"create_checklist:{cand['title']}"
            if not already_cmt and not self.is_in_cooldown(key_chk, now_dt=eff_now):
                suggestions.append(
                    (
                        90,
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

        # Tier 3: Cross-day saved ShareInbox recall (`recall_shares`)
        query_for_shares = message.strip() or (cand["title"] if cand else "")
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
        if mem_store is not None:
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
        eff_key = str(action_key or "").strip() or f"{atype}:{new_id('act')}"

        if atype == "create_checklist":
            rec = self.create_commitment(
                title=str(data.get("title") or "待办事项"),
                due_at=str(data.get("due_at") or ""),
                checklist=list(data.get("checklist") or ()),
                source_ref=str(data.get("source_ref") or ""),
                source_excerpt=str(data.get("source_excerpt") or ""),
                mission_id=str(data.get("mission_id") or ""),
            )
            self.record_accept(eff_key, atype)
            return {"accepted": True, "action_type": atype, "commitment": rec.to_dict()}

        if atype == "create_reminder":
            cid = str(data.get("commitment_id") or "").strip()
            rem_at = str(data.get("reminder_at") or data.get("due_at") or "").strip()
            if not rem_at:
                raise ProactiveActionError("create_reminder requires reminder_at or due_at")
            if cid:
                rec = self.schedule_reminder(cid, rem_at)
            else:
                # Reuse matching open commitment if already saved so reminder attaches cleanly.
                title = str(data.get("title") or "事项提醒")
                due_at = str(data.get("due_at") or rem_at)
                existing = next(
                    (c for c in self.list_commitments(status="pending", limit=30) if c.title == title),
                    None,
                )
                if existing is not None:
                    rec = self.schedule_reminder(existing.commitment_id, rem_at)
                else:
                    rec = self.create_commitment(
                        title=title,
                        due_at=due_at,
                        checklist=list(data.get("checklist") or ()),
                        reminder_at=rem_at,
                        source_ref=str(data.get("source_ref") or ""),
                        source_excerpt=str(data.get("source_excerpt") or ""),
                        mission_id=str(data.get("mission_id") or ""),
                    )
            self.record_accept(eff_key, atype)
            return {
                "accepted": True,
                "action_type": atype,
                "commitment": rec.to_dict(),
                "ics": self.render_ics(rec.commitment_id),
            }

        if atype == "recall_shares":
            shares_store = getattr(runtime, "shares", None)
            if shares_store is None:
                raise ProactiveActionError("share_inbox unavailable")
            raw_ids = [str(s).strip() for s in (data.get("share_ids") or ()) if str(s).strip()]
            if raw_ids:
                shares_store.mark_used(raw_ids)
                selected = [
                    it.to_dict()
                    for it in shares_store.list_shares(limit=250)
                    if it.share_id in set(raw_ids)
                ]
            else:
                query = str(data.get("query") or "")
                hits = shares_store.search_relevant(query, limit=5)
                shares_store.mark_used([h.share_id for h in hits])
                selected = [h.to_dict() for h in hits]
            self.record_accept(eff_key, atype)
            return {"accepted": True, "action_type": atype, "shares": selected}

        # confirm_preference
        mem_id = str(data.get("memory_id") or "").strip()
        if not mem_id:
            raise ProactiveActionError("confirm_preference requires memory_id")
        confirmed = runtime.memory.confirm_memory(mem_id, confirmed_by=actor or "owner")
        self.record_accept(eff_key, atype)
        return {"accepted": True, "action_type": atype, "memory": confirmed.to_dict()}

    def dismiss_action(
        self,
        *,
        action_key: str,
        action_type: str,
        now_dt: datetime | None = None,
    ) -> dict[str, Any]:
        return self.record_dismiss(action_key, action_type, now_dt=now_dt)
