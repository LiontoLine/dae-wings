# ruff: noqa: RUF001
"""Proactive Trigger Daemon (Cron / Interval / Webhook / FileWatch) with anti-storm & Kill Switch.

Persisted in SQLite Schema v8 `triggers` table with immutable audit events in `EventStore`:
- **Cron**: zero-dependency 5-field UTC expression evaluator (`min hour dom month dow`).
- **Interval**: periodic polling (`"60"`, `"5m"`, `"1h"`, `"1d"`).
- **Webhook**: deduplicated inbound trigger firing with rate limiting.
- **FileWatch**: deterministic local directory fingerprint scanner (`"<dir>:<glob>"`).

Safety & resilience guardrails:
1. **Global Kill Switch**: atomically persisted to `.service/dots_kill_switch.json`; when
   engaged, every trigger evaluation immediately refuses with `kill_switch_active`.
2. **Deduplication**: identical `dedup_key` (repeated webhook delivery or unchanged file
   tree snapshot) never triggers duplicate sessions.
3. **Rate Limit & Exponential Failure Backoff**: enforces `min_interval_sec` and backs off
   `min_interval_sec * 2**failures` (capped at 64x) after consecutive execution errors.
4. **Daily/Weekly Token Budget Circuit Breaker**: checks both mission daily token usage and
   rolling 7-day token spend before firing, pushing an alert via `ChannelDispatcher` when
   a budget breaker trips.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from daedalus.domain.canonical import digest_of, sha256_hex
from daedalus.domain.fsm import RUN_TERMINAL, RunState
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.channels import (
    ChannelDispatcher,
    NotificationMessage,
    NotificationSeverity,
)
from daedalus.harness.contracts import TriggerKind
from daedalus.harness.handoff import MissionManager
from daedalus.infrastructure.knowledge import atomic_json
from daedalus.infrastructure.store.event_store import EventStore

TriggerCallback = Callable[["TriggerRecord", str, dict[str, Any]], Any]


class TriggerError(DaedalusError):
    code = "trigger_error"


def _parse_iso(ts: str) -> datetime | None:
    raw = str(ts or "").strip()
    if not raw:
        return None
    fixed = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(fixed)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def parse_interval_seconds(spec: str) -> int:
    """Parse an interval spec like `'60'`, `'30s'`, `'5m'`, `'2h'`, `'1d'` into positive seconds."""
    raw = str(spec or "").strip().lower()
    if not raw:
        raise TriggerError("interval schedule must be non-empty")
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    unit = raw[-1]
    if unit in multipliers:
        num_str = raw[:-1].strip()
        mult = multipliers[unit]
    else:
        num_str = raw
        mult = 1
    if not num_str.isdigit():
        raise TriggerError(f"invalid interval schedule: {spec!r}")
    seconds = int(num_str) * mult
    if seconds <= 0:
        raise TriggerError(f"interval schedule must be > 0 seconds, got {spec!r}")
    return seconds


def _parse_cron_field(token: str, minimum: int, maximum: int) -> frozenset[int]:
    values: set[int] = set()
    for part in token.split(","):
        piece = part.strip()
        if not piece:
            raise TriggerError(f"empty cron part in {token!r}")
        step = 1
        if "/" in piece:
            base, step_raw = piece.split("/", 1)
            if not step_raw.isdigit() or int(step_raw) <= 0:
                raise TriggerError(f"invalid cron step in {piece!r}")
            step = int(step_raw)
        else:
            base = piece

        if base == "*":
            start, end = minimum, maximum
        elif "-" in base:
            lo_raw, hi_raw = base.split("-", 1)
            if not (lo_raw.isdigit() and hi_raw.isdigit()):
                raise TriggerError(f"invalid cron range in {piece!r}")
            start, end = int(lo_raw), int(hi_raw)
        elif base.isdigit():
            start = end = int(base)
        else:
            raise TriggerError(f"invalid cron token {piece!r}")

        if start < minimum or end > maximum or start > end:
            raise TriggerError(
                f"cron value {piece!r} out of bounds [{minimum}, {maximum}]"
            )
        values.update(range(start, end + 1, step))
    return frozenset(values)


def validate_cron_expression(expr: str) -> tuple[frozenset[int], ...]:
    """Validate a standard 5-field UTC cron expression (`min hour dom month dow`)."""
    parts = expr.strip().split()
    if len(parts) != 5:
        raise TriggerError(f"cron expression must have 5 fields, got {expr!r}")
    minutes = _parse_cron_field(parts[0], 0, 59)
    hours = _parse_cron_field(parts[1], 0, 23)
    dom = _parse_cron_field(parts[2], 1, 31)
    months = _parse_cron_field(parts[3], 1, 12)
    raw_dow = _parse_cron_field(parts[4], 0, 7)
    dow = frozenset(0 if d == 7 else d for d in raw_dow)
    return (minutes, hours, dom, months, dow)


def cron_matches(expr: str, dt: datetime, *, tz: tzinfo | None = None) -> bool:
    """Return True when datetime `dt` (in `tz`, defaulting to UTC) matches 5-field cron `expr`."""
    minutes, hours, dom, months, dow = validate_cron_expression(expr)
    target_tz = tz or UTC
    base_dt = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    local_dt = base_dt.astimezone(target_tz)
    # Python weekday(): Monday=0..Sunday=6; standard cron dow: Sunday=0, Monday=1..Saturday=6
    cron_dow = (local_dt.weekday() + 1) % 7
    return (
        local_dt.minute in minutes
        and local_dt.hour in hours
        and local_dt.day in dom
        and local_dt.month in months
        and cron_dow in dow
    )


def compute_file_watch_digest(pattern_spec: str) -> str:
    """Deterministically hash matching regular files under `<dir>:<glob>` (symlink-safe)."""
    raw = pattern_spec.strip()
    if ":" in raw:
        dir_str, glob_pat = raw.rsplit(":", 1)
    else:
        dir_str, glob_pat = raw, "*"
    root = Path(dir_str).expanduser().resolve()
    if not root.is_dir():
        return ""
    glob_clean = glob_pat.strip() or "*"
    entries: list[tuple[str, int, int]] = []
    for candidate in sorted(root.rglob(glob_clean)):
        try:
            if candidate.is_symlink():
                continue
            resolved = candidate.resolve()
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            stat = resolved.stat()
            rel = resolved.relative_to(root).as_posix()
            entries.append((rel, int(stat.st_size), int(stat.st_mtime_ns)))
        except OSError:
            continue
    return sha256_hex(json.dumps(entries, separators=(",", ":")).encode("utf-8"))


@dataclass(frozen=True, slots=True)
class TriggerRecord:
    trigger_id: str
    mission_id: str
    kind: TriggerKind
    schedule_or_pattern: str
    enabled: bool
    min_interval_sec: int
    max_fires_per_day: int
    fires_today: int
    budget_day: str
    last_fired_at: str
    last_dedup_key: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "trigger_id": self.trigger_id,
            "mission_id": self.mission_id,
            "kind": self.kind.value,
            "schedule_or_pattern": self.schedule_or_pattern,
            "enabled": self.enabled,
            "min_interval_sec": self.min_interval_sec,
            "max_fires_per_day": self.max_fires_per_day,
            "fires_today": self.fires_today,
            "budget_day": self.budget_day,
            "last_fired_at": self.last_fired_at,
            "last_dedup_key": self.last_dedup_key,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @staticmethod
    def from_row(row: Any) -> TriggerRecord:
        data = dict(row)
        return TriggerRecord(
            trigger_id=str(data["trigger_id"]),
            mission_id=str(data["mission_id"]),
            kind=TriggerKind(str(data["kind"])),
            schedule_or_pattern=str(data["schedule_or_pattern"]),
            enabled=bool(data["enabled"]),
            min_interval_sec=int(data["min_interval_sec"]),
            max_fires_per_day=int(data["max_fires_per_day"]),
            fires_today=int(data["fires_today"]),
            budget_day=str(data["budget_day"] or ""),
            last_fired_at=str(data["last_fired_at"] or ""),
            last_dedup_key=str(data["last_dedup_key"] or ""),
            created_at=str(data["created_at"] or ""),
            updated_at=str(data["updated_at"] or ""),
        )


@dataclass(frozen=True, slots=True)
class FireDecision:
    trigger_id: str
    mission_id: str
    fired: bool
    reason: str
    dedup_key: str = ""
    fires_today: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "trigger_id": self.trigger_id,
            "mission_id": self.mission_id,
            "fired": self.fired,
            "reason": self.reason,
            "dedup_key": self.dedup_key,
            "fires_today": self.fires_today,
        }


class TriggerDaemon:
    """Standing proactive scheduler with dedup, backoff, budget circuit breaker, and Kill Switch."""

    def __init__(
        self,
        *,
        store: EventStore,
        missions: MissionManager,
        workspace_root: Path,
        on_fire: TriggerCallback,
        channels: ChannelDispatcher | None = None,
        weekly_token_limit: int = 0,
        poll_interval_sec: float = 5.0,
        blocked_cooldown_sec: float = 300.0,
        timezone: str = "UTC",
    ) -> None:
        self.store = store
        self.missions = missions
        self.workspace_root = Path(workspace_root).resolve()
        self._on_fire = on_fire
        self.channels = channels
        self.weekly_token_limit = max(0, int(weekly_token_limit))
        self.poll_interval_sec = max(0.2, float(poll_interval_sec))
        self._blocked_cooldown_sec = max(0.0, float(blocked_cooldown_sec))
        tz_name = str(timezone or "UTC").strip() or "UTC"
        self._tz: tzinfo = UTC if tz_name.upper() == "UTC" else ZoneInfo(tz_name)
        self._kill_switch_path = self.workspace_root / ".service" / "dots_kill_switch.json"
        self._lock = threading.RLock()
        self._fire_lock = threading.RLock()
        self._consecutive_failures: dict[str, int] = {}
        self._last_failure_at: dict[str, datetime] = {}
        self._blocked_cooldown: dict[tuple[str, str], datetime] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------ kill switch
    def kill_switch_status(self) -> dict[str, Any]:
        if not self._kill_switch_path.exists():
            return {"active": False, "actor": "", "reason": "", "updated_at": ""}
        try:
            data = json.loads(self._kill_switch_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            # Fail closed if kill-switch file exists but is unreadable/corrupted.
            return {
                "active": True,
                "actor": "system",
                "reason": "kill_switch_file_unreadable",
                "updated_at": utc_now(),
            }
        return {
            "active": bool(data.get("active", False)),
            "actor": str(data.get("actor", "")),
            "reason": str(data.get("reason", "")),
            "updated_at": str(data.get("updated_at", "")),
        }

    @property
    def kill_switch_active(self) -> bool:
        return bool(self.kill_switch_status()["active"])

    @property
    def is_running(self) -> bool:
        """True only when the background trigger polling thread is actually alive."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def activate_kill_switch(
        self,
        *,
        actor: str = "owner",
        reason: str = "emergency_stop",
    ) -> dict[str, Any]:
        now = utc_now()
        payload = {
            "active": True,
            "actor": actor.strip() or "owner",
            "reason": reason.strip()[:240] or "emergency_stop",
            "updated_at": now,
        }
        atomic_json(self._kill_switch_path, payload)
        with self.store.transaction():
            self.store.append_in_transaction(
                aggregate_id="triggers:global",
                execution_id="triggers:global",
                event_type="TriggerKillSwitchChanged",
                actor=payload["actor"],
                payload=payload,
            )
        if self.channels is not None:
            self.channels.notify(
                NotificationMessage(
                    severity=NotificationSeverity.ALERT,
                    title="Dots 全局急停开关已激活",
                    summary=f"所有常驻触发器已冻结（操作者：{payload['actor']}，原因：{payload['reason']}）。",
                )
            )
        return payload

    def deactivate_kill_switch(
        self,
        *,
        actor: str = "owner",
        reason: str = "resumed_by_owner",
    ) -> dict[str, Any]:
        now = utc_now()
        payload = {
            "active": False,
            "actor": actor.strip() or "owner",
            "reason": reason.strip()[:240] or "resumed_by_owner",
            "updated_at": now,
        }
        atomic_json(self._kill_switch_path, payload)
        with self.store.transaction():
            self.store.append_in_transaction(
                aggregate_id="triggers:global",
                execution_id="triggers:global",
                event_type="TriggerKillSwitchChanged",
                actor=payload["actor"],
                payload=payload,
            )
        return payload

    # ------------------------------------------------------------------ CRUD
    def register_trigger(
        self,
        *,
        mission_id: str,
        kind: TriggerKind,
        schedule_or_pattern: str,
        min_interval_sec: int = 60,
        max_fires_per_day: int = 24,
        enabled: bool = True,
        actor: str = "owner",
    ) -> TriggerRecord:
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            raise TriggerError(f"unknown mission_id: {mission_id!r}")
        spec = schedule_or_pattern.strip()
        if not spec:
            raise TriggerError("schedule_or_pattern must be non-empty")
        if kind is TriggerKind.CRON:
            validate_cron_expression(spec)
        elif kind is TriggerKind.INTERVAL:
            parse_interval_seconds(spec)

        now = utc_now()
        today = now[:10]
        trigger_id = new_id("trg")
        initial_dedup = (
            compute_file_watch_digest(spec) if kind is TriggerKind.FILE_WATCH else ""
        )
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO triggers (
                    trigger_id, mission_id, kind, schedule_or_pattern, enabled,
                    min_interval_sec, max_fires_per_day, fires_today, budget_day,
                    last_fired_at, last_dedup_key, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, '', ?, ?, ?)
                """,
                (
                    trigger_id,
                    mission_id,
                    kind.value,
                    spec,
                    1 if enabled else 0,
                    max(0, int(min_interval_sec)),
                    max(1, int(max_fires_per_day)),
                    today,
                    initial_dedup,
                    now,
                    now,
                ),
            )
            self.store.append_in_transaction(
                aggregate_id=f"trigger:{trigger_id}",
                execution_id=mission_id,
                event_type="TriggerRegistered",
                actor=actor,
                payload={
                    "trigger_id": trigger_id,
                    "mission_id": mission_id,
                    "kind": kind.value,
                    "schedule_or_pattern": spec,
                    "min_interval_sec": max(0, int(min_interval_sec)),
                    "max_fires_per_day": max(1, int(max_fires_per_day)),
                },
            )
            row = conn.execute(
                "SELECT * FROM triggers WHERE trigger_id = ?",
                (trigger_id,),
            ).fetchone()
            return TriggerRecord.from_row(row)

    def get_trigger(self, trigger_id: str) -> TriggerRecord | None:
        row = self.store.connection.execute(
            "SELECT * FROM triggers WHERE trigger_id = ?",
            (trigger_id,),
        ).fetchone()
        return TriggerRecord.from_row(row) if row else None

    def list_triggers(self, *, mission_id: str = "") -> list[TriggerRecord]:
        if mission_id:
            rows = self.store.connection.execute(
                "SELECT * FROM triggers WHERE mission_id = ? ORDER BY created_at ASC",
                (mission_id,),
            ).fetchall()
        else:
            rows = self.store.connection.execute(
                "SELECT * FROM triggers ORDER BY created_at ASC"
            ).fetchall()
        return [TriggerRecord.from_row(r) for r in rows]

    def set_enabled(self, trigger_id: str, enabled: bool) -> TriggerRecord:
        now = utc_now()
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM triggers WHERE trigger_id = ?",
                (trigger_id,),
            ).fetchone()
            if row is None:
                raise TriggerError(f"unknown trigger_id: {trigger_id!r}")
            conn.execute(
                "UPDATE triggers SET enabled = ?, updated_at = ? WHERE trigger_id = ?",
                (1 if enabled else 0, now, trigger_id),
            )
            updated = conn.execute(
                "SELECT * FROM triggers WHERE trigger_id = ?",
                (trigger_id,),
            ).fetchone()
            return TriggerRecord.from_row(updated)

    # ---------------------------------------------------------- budget & storm guardrails
    def _weekly_tokens_for_mission(self, mission_id: str, now_dt: datetime) -> int:
        cutoff = (now_dt - timedelta(days=7)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = self.store.connection.execute(
            """
            SELECT COALESCE(SUM(tokens_used), 0) AS total
            FROM sessions
            WHERE mission_id = ? AND started_at >= ?
            """,
            (mission_id, cutoff),
        ).fetchone()
        return int(row["total"] or 0) if row is not None else 0

    def _record_blocked(
        self,
        trigger: TriggerRecord,
        *,
        reason: str,
        dedup_key: str,
        alert: bool = False,
        now_dt: datetime | None = None,
        suppress_repeat_event: bool = False,
    ) -> FireDecision:
        effective_now = now_dt or datetime.now(UTC)
        in_cooldown = False
        if self._blocked_cooldown_sec > 0:
            key = (trigger.trigger_id, reason)
            with self._lock:
                prev = self._blocked_cooldown.get(key)
                if (
                    prev is not None
                    and (effective_now - prev).total_seconds() < self._blocked_cooldown_sec
                ):
                    in_cooldown = True
                else:
                    self._blocked_cooldown[key] = effective_now
        if not (suppress_repeat_event and in_cooldown):
            with self.store.transaction():
                self.store.append_in_transaction(
                    aggregate_id=f"trigger:{trigger.trigger_id}",
                    execution_id=trigger.mission_id,
                    event_type="TriggerBlocked",
                    actor="trigger_daemon",
                    payload={
                        "trigger_id": trigger.trigger_id,
                        "mission_id": trigger.mission_id,
                        "reason": reason,
                        "dedup_key": dedup_key[:64],
                    },
                )
        if alert and not in_cooldown and self.channels is not None:
            self.channels.notify(
                NotificationMessage(
                    severity=NotificationSeverity.ALERT,
                    title=f"Dots 触发器预算熔断：{trigger.trigger_id}",
                    summary=f"任务 {trigger.mission_id} 触发器因 {reason} 被熔断暂停。",
                    mission_id=trigger.mission_id,
                )
            )
        return FireDecision(
            trigger_id=trigger.trigger_id,
            mission_id=trigger.mission_id,
            fired=False,
            reason=reason,
            dedup_key=dedup_key,
            fires_today=trigger.fires_today,
        )

    def _attempt_fire(
        self,
        trigger: TriggerRecord,
        *,
        dedup_key: str,
        event_payload: dict[str, Any],
        now_dt: datetime,
        suppress_repeat_event: bool = False,
    ) -> FireDecision:
        now_iso = now_dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        today = now_iso[:10]

        with self._fire_lock:
            fresh = self.get_trigger(trigger.trigger_id)
            if fresh is None:
                return FireDecision(
                    trigger_id=trigger.trigger_id,
                    mission_id=trigger.mission_id,
                    fired=False,
                    reason="trigger_missing",
                    dedup_key=dedup_key,
                    fires_today=trigger.fires_today,
                )
            trigger = fresh

            if self.kill_switch_active:
                return self._record_blocked(
                    trigger,
                    reason="kill_switch_active",
                    dedup_key=dedup_key,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )
            if not trigger.enabled:
                return FireDecision(
                    trigger_id=trigger.trigger_id,
                    mission_id=trigger.mission_id,
                    fired=False,
                    reason="trigger_disabled",
                    dedup_key=dedup_key,
                    fires_today=trigger.fires_today,
                )

            mission = self.missions.get_mission(trigger.mission_id)
            if mission is None or (
                mission.status in RUN_TERMINAL and mission.status is not RunState.COMPLETED
            ):
                return self._record_blocked(
                    trigger,
                    reason="mission_terminal_or_missing",
                    dedup_key=dedup_key,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )

            # Dedup check (repeated webhook or unchanged file snapshot).
            if dedup_key and dedup_key == trigger.last_dedup_key:
                return self._record_blocked(
                    trigger,
                    reason="duplicate_event",
                    dedup_key=dedup_key,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )

            # Exponential failure backoff.
            with self._lock:
                failures = self._consecutive_failures.get(trigger.trigger_id, 0)
                last_fail = self._last_failure_at.get(trigger.trigger_id)
            if failures > 0 and last_fail is not None:
                backoff_sec = max(1, trigger.min_interval_sec) * (2 ** min(failures, 6))
                if (now_dt - last_fail).total_seconds() < backoff_sec:
                    return self._record_blocked(
                        trigger,
                        reason="backoff_cooling",
                        dedup_key=dedup_key,
                        now_dt=now_dt,
                        suppress_repeat_event=suppress_repeat_event,
                    )

            # Minimum interval rate limiting.
            if trigger.last_fired_at and trigger.min_interval_sec > 0:
                last_dt = _parse_iso(trigger.last_fired_at)
                if (
                    last_dt is not None
                    and (now_dt - last_dt).total_seconds() < trigger.min_interval_sec
                ):
                    return self._record_blocked(
                        trigger,
                        reason="rate_limited_min_interval",
                        dedup_key=dedup_key,
                        now_dt=now_dt,
                        suppress_repeat_event=suppress_repeat_event,
                    )

            # Daily fire ceiling (UTC day rollover).
            fires_today = trigger.fires_today if trigger.budget_day == today else 0
            if fires_today >= trigger.max_fires_per_day:
                return self._record_blocked(
                    trigger,
                    reason="max_fires_per_day_exceeded",
                    dedup_key=dedup_key,
                    alert=True,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )

            # Daily & weekly mission token budget circuit breakers.
            tokens_today = mission.tokens_used_today if mission.budget_day == today else 0
            if mission.daily_token_limit > 0 and tokens_today >= mission.daily_token_limit:
                return self._record_blocked(
                    trigger,
                    reason="daily_budget_exceeded",
                    dedup_key=dedup_key,
                    alert=True,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )
            if self.weekly_token_limit > 0:
                weekly_used = self._weekly_tokens_for_mission(mission.mission_id, now_dt)
                if weekly_used >= self.weekly_token_limit:
                    return self._record_blocked(
                        trigger,
                        reason="weekly_budget_exceeded",
                        dedup_key=dedup_key,
                        alert=True,
                        now_dt=now_dt,
                        suppress_repeat_event=suppress_repeat_event,
                    )

            # Persist fire accounting atomically BEFORE running callback so concurrent
            # ticks/webhooks or replays can never double-fire.
            with self.store.transaction() as conn:
                live_row = conn.execute(
                    "SELECT * FROM triggers WHERE trigger_id = ?",
                    (trigger.trigger_id,),
                ).fetchone()
                if live_row is None:
                    return FireDecision(
                        trigger_id=trigger.trigger_id,
                        mission_id=trigger.mission_id,
                        fired=False,
                        reason="trigger_missing",
                        dedup_key=dedup_key,
                        fires_today=trigger.fires_today,
                    )
                live = TriggerRecord.from_row(live_row)
                if dedup_key and dedup_key == live.last_dedup_key:
                    return FireDecision(
                        trigger_id=live.trigger_id,
                        mission_id=live.mission_id,
                        fired=False,
                        reason="duplicate_event",
                        dedup_key=dedup_key,
                        fires_today=live.fires_today,
                    )
                live_fires = live.fires_today if live.budget_day == today else 0
                if live_fires >= live.max_fires_per_day:
                    return FireDecision(
                        trigger_id=live.trigger_id,
                        mission_id=live.mission_id,
                        fired=False,
                        reason="max_fires_per_day_exceeded",
                        dedup_key=dedup_key,
                        fires_today=live_fires,
                    )
                new_fires = live_fires + 1
                conn.execute(
                    """
                    UPDATE triggers
                    SET fires_today = ?, budget_day = ?, last_fired_at = ?,
                        last_dedup_key = ?, updated_at = ?
                    WHERE trigger_id = ?
                    """,
                    (new_fires, today, now_iso, dedup_key, now_iso, live.trigger_id),
                )
                self.store.append_in_transaction(
                    aggregate_id=f"trigger:{live.trigger_id}",
                    execution_id=live.mission_id,
                    event_type="TriggerFired",
                    actor="trigger_daemon",
                    payload={
                        "trigger_id": live.trigger_id,
                        "mission_id": live.mission_id,
                        "kind": live.kind.value,
                        "dedup_key": dedup_key[:64],
                        "fires_today": new_fires,
                    },
                )
                updated_trigger = TriggerRecord.from_row(
                    conn.execute(
                        "SELECT * FROM triggers WHERE trigger_id = ?",
                        (live.trigger_id,),
                    ).fetchone()
                )

        try:
            self._on_fire(updated_trigger, dedup_key, event_payload)
        except Exception as error:  # noqa: BLE001 - isolate callback failure into backoff state
            with self._lock:
                self._consecutive_failures[trigger.trigger_id] = failures + 1
                self._last_failure_at[trigger.trigger_id] = now_dt
            return FireDecision(
                trigger_id=trigger.trigger_id,
                mission_id=trigger.mission_id,
                fired=False,
                reason=f"callback_error: {error}",
                dedup_key=dedup_key,
                fires_today=new_fires,
            )

        with self._lock:
            self._consecutive_failures.pop(trigger.trigger_id, None)
            self._last_failure_at.pop(trigger.trigger_id, None)
            for k in [k for k in self._blocked_cooldown if k[0] == trigger.trigger_id]:
                self._blocked_cooldown.pop(k, None)
        return FireDecision(
            trigger_id=trigger.trigger_id,
            mission_id=trigger.mission_id,
            fired=True,
            reason="fired",
            dedup_key=dedup_key,
            fires_today=new_fires,
        )

    # ---------------------------------------------------------- evaluation entry points
    def fire_webhook(
        self,
        trigger_id: str,
        *,
        payload: dict[str, Any] | None = None,
        dedup_key: str = "",
        now_iso: str = "",
    ) -> FireDecision:
        trigger = self.get_trigger(trigger_id)
        if trigger is None:
            raise TriggerError(f"unknown trigger_id: {trigger_id!r}")
        if trigger.kind is not TriggerKind.WEBHOOK:
            raise TriggerError(f"trigger {trigger_id!r} is {trigger.kind.value}, not webhook")
        now_dt = _parse_iso(now_iso or utc_now()) or datetime.now(UTC)
        body = dict(payload or {})
        effective_key = dedup_key.strip() or digest_of(body)
        return self._attempt_fire(
            trigger,
            dedup_key=effective_key,
            event_payload=body,
            now_dt=now_dt,
        )

    def tick(self, *, now_iso: str = "") -> list[FireDecision]:
        """Deterministically evaluate all enabled Cron, Interval, and FileWatch triggers."""
        now_dt = _parse_iso(now_iso or utc_now()) or datetime.now(UTC)
        decisions: list[FireDecision] = []
        for trigger in self.list_triggers():
            if not trigger.enabled or trigger.kind is TriggerKind.WEBHOOK:
                continue
            if trigger.kind is TriggerKind.CRON:
                if not cron_matches(trigger.schedule_or_pattern, now_dt, tz=self._tz):
                    continue
                minute_bucket = now_dt.astimezone(self._tz).strftime("%Y-%m-%dT%H:%M")
                decisions.append(
                    self._attempt_fire(
                        trigger,
                        dedup_key=f"cron:{minute_bucket}",
                        event_payload={"cron": trigger.schedule_or_pattern, "at": minute_bucket},
                        now_dt=now_dt,
                        suppress_repeat_event=True,
                    )
                )
            elif trigger.kind is TriggerKind.INTERVAL:
                period = parse_interval_seconds(trigger.schedule_or_pattern)
                last_dt = _parse_iso(trigger.last_fired_at)
                if last_dt is not None and (now_dt - last_dt).total_seconds() < period:
                    continue
                bucket = int(now_dt.timestamp()) // max(1, period)
                decisions.append(
                    self._attempt_fire(
                        trigger,
                        dedup_key=f"interval:{bucket}",
                        event_payload={"interval_sec": period},
                        now_dt=now_dt,
                        suppress_repeat_event=True,
                    )
                )
            elif trigger.kind is TriggerKind.FILE_WATCH:
                digest = compute_file_watch_digest(trigger.schedule_or_pattern)
                if not digest or digest == trigger.last_dedup_key:
                    continue
                decisions.append(
                    self._attempt_fire(
                        trigger,
                        dedup_key=digest,
                        event_payload={
                            "watch_pattern": trigger.schedule_or_pattern,
                            "digest": digest,
                        },
                        now_dt=now_dt,
                        suppress_repeat_event=True,
                    )
                )
        return decisions

    # ---------------------------------------------------------- background loop lifecycle
    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()

            def _loop() -> None:
                while not self._stop_event.wait(self.poll_interval_sec):
                    if not self.kill_switch_active:
                        self.tick()

            self._thread = threading.Thread(
                target=_loop,
                name="dots-trigger-daemon",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None:
            thread.join(timeout=5.0)
