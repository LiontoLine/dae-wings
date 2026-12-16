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
import os
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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


def detect_local_timezone_name() -> str:
    """Detect the host's IANA timezone name (e.g. `Asia/Shanghai`) without external deps."""
    env_tz = str(os.environ.get("DAEDALUS_TIMEZONE") or os.environ.get("TZ") or "").strip()
    if env_tz:
        cleaned = env_tz.lstrip(":")
        if cleaned.upper() == "UTC":
            return "UTC"
        try:
            ZoneInfo(cleaned)
            return cleaned
        except ZoneInfoNotFoundError:
            pass
    # macOS / Linux `/etc/localtime` symlink -> `.../zoneinfo/Asia/Shanghai`
    try:
        localtime_path = Path("/etc/localtime")
        if localtime_path.is_symlink():
            resolved = str(localtime_path.resolve())
            marker = "zoneinfo/"
            idx = resolved.find(marker)
            if idx != -1:
                candidate = resolved[idx + len(marker) :].strip("/")
                if candidate:
                    ZoneInfo(candidate)
                    return candidate
    except (OSError, ZoneInfoNotFoundError):
        pass
    # Linux `/etc/timezone`
    try:
        tz_file = Path("/etc/timezone")
        if tz_file.is_file():
            candidate = tz_file.read_text(encoding="utf-8").strip()
            if candidate:
                ZoneInfo(candidate)
                return candidate
    except (OSError, ZoneInfoNotFoundError):
        pass
    return "local"


def resolve_tzinfo(tz_name: str, *, fallback: tzinfo | None = None) -> tzinfo:
    """Resolve an IANA name, `'UTC'`, or `'local'` into a concrete `tzinfo`."""
    raw = str(tz_name or "").strip()
    if not raw:
        return fallback or UTC
    if raw.upper() == "UTC":
        return UTC
    if raw.lower() == "local":
        return datetime.now().astimezone().tzinfo or UTC
    try:
        return ZoneInfo(raw)
    except ZoneInfoNotFoundError:
        return fallback or (datetime.now().astimezone().tzinfo or UTC)


@dataclass(frozen=True, slots=True)
class TriggerPlan:
    """Persistent business-level task plan attached to a scheduled trigger."""

    trigger_id: str
    template_id: str = "custom"
    name: str = ""
    timezone: str = ""
    task_goal: str = ""
    data_sources: tuple[str, ...] = ()
    output_path: str = ""
    completion_criteria: str = ""
    notify_mode: str = "attention_only"  # always | attention_only | silent
    token_budget: int = 0
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "trigger_id": self.trigger_id,
            "template_id": self.template_id,
            "name": self.name,
            "timezone": self.timezone,
            "task_goal": self.task_goal,
            "data_sources": list(self.data_sources),
            "output_path": self.output_path,
            "completion_criteria": self.completion_criteria,
            "notify_mode": self.notify_mode,
            "token_budget": self.token_budget,
            "updated_at": self.updated_at,
        }

    @staticmethod
    def from_row(row: Any) -> TriggerPlan:
        data = dict(row)
        try:
            raw_sources = json.loads(str(data.get("data_sources_json") or "[]"))
            sources = tuple(str(x) for x in raw_sources if str(x).strip()) if isinstance(raw_sources, list) else ()
        except json.JSONDecodeError:
            sources = ()
        return TriggerPlan(
            trigger_id=str(data["trigger_id"]),
            template_id=str(data.get("template_id") or "custom"),
            name=str(data.get("name") or ""),
            timezone=str(data.get("timezone") or ""),
            task_goal=str(data.get("task_goal") or ""),
            data_sources=sources,
            output_path=str(data.get("output_path") or ""),
            completion_criteria=str(data.get("completion_criteria") or ""),
            notify_mode=str(data.get("notify_mode") or "attention_only"),
            token_budget=int(data.get("token_budget") or 0),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(frozen=True, slots=True)
class TriggerRunReceipt:
    """Durable execution receipt for a single scheduled/webhook trigger firing."""

    run_id: str
    trigger_id: str
    dedup_key: str
    mission_id: str
    session_id: str
    status: str  # DISPATCHED | SUCCEEDED | NEEDS_CONFIRMATION | PARTIAL | FAILED | RECONCILE_REQUIRED | SKIPPED
    delivery_grade: str
    output_paths: tuple[str, ...]
    summary: str
    error: str
    started_at: str
    finished_at: str
    dispatch_status: str = "DISPATCHED"  # DISPATCHED | DISPATCH_FAILED
    execution_status: str = "RUNNING"  # RUNNING | COMPLETED | FAILED | INTERRUPTED | SKIPPED

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "trigger_id": self.trigger_id,
            "dedup_key": self.dedup_key,
            "mission_id": self.mission_id,
            "session_id": self.session_id,
            "status": self.status,
            "dispatch_status": self.dispatch_status,
            "execution_status": self.execution_status,
            "delivery_grade": self.delivery_grade,
            "output_paths": list(self.output_paths),
            "summary": self.summary,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    @staticmethod
    def from_row(row: Any) -> TriggerRunReceipt:
        data = dict(row)
        try:
            raw_paths = json.loads(str(data.get("output_paths_json") or "[]"))
            paths = tuple(str(x) for x in raw_paths if str(x).strip()) if isinstance(raw_paths, list) else ()
        except json.JSONDecodeError:
            paths = ()
        status = str(data.get("status") or "DISPATCHED")
        session_id = str(data.get("session_id") or "")
        dispatch_status = str(data.get("dispatch_status") or "").strip() or (
            "DISPATCH_FAILED" if status == "FAILED" and not session_id else "DISPATCHED"
        )
        exec_fallback = {
            "DISPATCHED": "RUNNING",
            "SUCCEEDED": "COMPLETED",
            "NEEDS_CONFIRMATION": "COMPLETED",
            "PARTIAL": "COMPLETED",
            "FAILED": "FAILED",
            "RECONCILE_REQUIRED": "INTERRUPTED",
            "SKIPPED": "SKIPPED",
        }.get(status, "RUNNING")
        execution_status = str(data.get("execution_status") or "").strip() or exec_fallback
        return TriggerRunReceipt(
            run_id=str(data["run_id"]),
            trigger_id=str(data["trigger_id"]),
            dedup_key=str(data.get("dedup_key") or ""),
            mission_id=str(data["mission_id"]),
            session_id=session_id,
            status=status,
            delivery_grade=str(data.get("delivery_grade") or ""),
            output_paths=paths,
            summary=str(data.get("summary") or ""),
            error=str(data.get("error") or ""),
            started_at=str(data.get("started_at") or ""),
            finished_at=str(data.get("finished_at") or ""),
            dispatch_status=dispatch_status,
            execution_status=execution_status,
        )


TASK_PLAN_TEMPLATES: dict[str, dict[str, Any]] = {
    "morning_brief": {
        "template_id": "morning_brief",
        "name": "工作日晨报",
        "kind": TriggerKind.CRON,
        "schedule_or_pattern": "0 9 * * 1-5",
        "min_interval_sec": 300,
        "max_fires_per_day": 4,
        "task_goal": "整理昨日活动雷达、工作区变更素材、未完成待办与待签批动作，生成结构化晨报草稿",
        "data_sources": ("radar:yesterday", "workspace:sources/", "workspace:drafts/", "approvals:pending"),
        "output_path": "drafts/daily/morning-brief-{date}.md",
        "completion_criteria": "使用 fs_write 写入非空晨报草稿，每条关键结论标注 [来源: ...] 出处，并列出今日优先事项与阻塞项",
        "notify_mode": "always",
        "token_budget": 30_000,
    },
    "weekly_report": {
        "template_id": "weekly_report",
        "name": "每周工作总结",
        "kind": TriggerKind.CRON,
        "schedule_or_pattern": "0 17 * * 5",
        "min_interval_sec": 300,
        "max_fires_per_day": 4,
        "task_goal": "汇总本周 Git/工作区产出、核心成果、阻塞项与下周计划，生成可直接审阅的周报草稿",
        "data_sources": ("git:week", "radar:week", "workspace:sources/", "workspace:drafts/", "missions:recent"),
        "output_path": "drafts/weekly/weekly-report-{date}.md",
        "completion_criteria": "使用 fs_write 写入非空周报草稿并标注出处；缺失来源的条目必须显式标明 ⚠️ 来源待确认",
        "notify_mode": "always",
        "token_budget": 50_000,
    },
    "hourly_patrol": {
        "template_id": "hourly_patrol",
        "name": "每小时轻量巡检",
        "kind": TriggerKind.INTERVAL,
        "schedule_or_pattern": "1h",
        "min_interval_sec": 1800,
        "max_fires_per_day": 24,
        "task_goal": "检查受管任务阻塞项、超时未签批动作与近期变更文件；仅在存在真实待处理项或异常时发出提醒",
        "data_sources": ("missions:active", "approvals:pending", "radar:today"),
        "output_path": "",
        "completion_criteria": "核查所有在途事项；若无异常则简明回报一切正常（静默低干扰），若有异常则列出具体事项与建议动作",
        "notify_mode": "attention_only",
        "token_budget": 12_000,
    },
}


def resolve_plan_output_path(output_path_template: str, *, local_date: str) -> str:
    raw = str(output_path_template or "").strip()
    if not raw:
        return ""
    return raw.replace("{date}", local_date).replace("{day}", local_date)


def render_trigger_task_prompt(
    trigger: TriggerRecord,
    plan: TriggerPlan | None,
    *,
    dedup_key: str,
    payload: dict[str, Any],
    local_date: str,
    evidence_context: str = "",
) -> tuple[str, str]:
    """Render an actionable business prompt with real harvested evidence + resolved output path."""
    if plan is None or not (plan.task_goal or plan.output_path or plan.completion_criteria):
        summary = json.dumps(payload, ensure_ascii=False)[:500]
        base = f"[TRIGGER:{trigger.kind.value}] {summary}"
        if evidence_context.strip():
            base = f"{base}\n\n{evidence_context.strip()}"
        return base, ""

    resolved_out = resolve_plan_output_path(plan.output_path, local_date=local_date)
    lines = [
        f"[SCHEDULED_TASK:{plan.template_id}] {plan.name or trigger.trigger_id}",
        f"- 触发时间（本地日期）：{local_date}（时区：{plan.timezone or 'local'}，批次：{dedup_key}）",
    ]
    if plan.task_goal:
        lines.append(f"- 任务目标：{plan.task_goal}")
    if plan.data_sources:
        lines.append(f"- 数据来源：{', '.join(plan.data_sources)}")
    if resolved_out:
        lines.append(f"- 产出路径：必须通过 `fs_write` 在本轮重新写入 `{resolved_out}`（不可复用旧文件充当本轮产出）")
    if plan.completion_criteria:
        lines.append(f"- 验收条件：{plan.completion_criteria}")
    lines.append(
        "- 真实性要求：只能引用真实存在且哈希匹配的文件（`[来源: 相对路径 @8位哈希]`）；"
        "不得虚构已完成项或不存在的引用；缺失来源的信息请明确标注 `⚠️ 来源待确认`。"
    )
    if evidence_context.strip():
        lines.append("")
        lines.append(evidence_context.strip())
    return "\n".join(lines), resolved_out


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
    run_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "trigger_id": self.trigger_id,
            "mission_id": self.mission_id,
            "fired": self.fired,
            "reason": self.reason,
            "dedup_key": self.dedup_key,
            "fires_today": self.fires_today,
            "run_id": self.run_id,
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
        can_dispatch: Callable[[], bool] | None = None,
        on_tick_hook: Callable[[datetime], list[FireDecision]] | None = None,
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
        self.timezone_name = tz_name
        self._tz: tzinfo = resolve_tzinfo(tz_name, fallback=UTC)
        self._can_dispatch = can_dispatch
        self._on_tick_hook = on_tick_hook
        self._kill_switch_path = self.workspace_root / ".service" / "dots_kill_switch.json"
        self._lock = threading.RLock()
        self._fire_lock = threading.RLock()
        self._consecutive_failures: dict[str, int] = {}
        self._last_failure_at: dict[str, datetime] = {}
        self._blocked_cooldown: dict[tuple[str, str], datetime] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._ensure_plan_and_run_tables()
        self._hydrate_failure_backoff_from_runs()

    def _check_dispatch_ownership(self) -> bool:
        """Return True iff this runtime instance currently owns the workspace writer lock."""
        if self._can_dispatch is None:
            return True
        return bool(self._can_dispatch())

    def _ensure_plan_and_run_tables(self) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trigger_plans (
                    trigger_id TEXT PRIMARY KEY,
                    template_id TEXT NOT NULL DEFAULT 'custom',
                    name TEXT NOT NULL DEFAULT '',
                    timezone TEXT NOT NULL DEFAULT '',
                    task_goal TEXT NOT NULL DEFAULT '',
                    data_sources_json TEXT NOT NULL DEFAULT '[]',
                    output_path TEXT NOT NULL DEFAULT '',
                    completion_criteria TEXT NOT NULL DEFAULT '',
                    notify_mode TEXT NOT NULL DEFAULT 'attention_only',
                    token_budget INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trigger_runs (
                    run_id TEXT PRIMARY KEY,
                    trigger_id TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    mission_id TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'DISPATCHED',
                    dispatch_status TEXT NOT NULL DEFAULT 'DISPATCHED',
                    execution_status TEXT NOT NULL DEFAULT 'RUNNING',
                    delivery_grade TEXT NOT NULL DEFAULT '',
                    output_paths_json TEXT NOT NULL DEFAULT '[]',
                    summary TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            existing_cols = {
                str(r[1])
                for r in conn.execute("PRAGMA table_info(trigger_runs)").fetchall()
            }
            added_legacy_cols = False
            if "dispatch_status" not in existing_cols:
                conn.execute(
                    "ALTER TABLE trigger_runs ADD COLUMN dispatch_status TEXT NOT NULL DEFAULT 'DISPATCHED'"
                )
                added_legacy_cols = True
            if "execution_status" not in existing_cols:
                conn.execute(
                    "ALTER TABLE trigger_runs ADD COLUMN execution_status TEXT NOT NULL DEFAULT 'RUNNING'"
                )
                added_legacy_cols = True
            # Backfill legacy rows so upgraded historical receipts never display execution_status='RUNNING'
            if added_legacy_cols or conn.execute(
                "SELECT 1 FROM trigger_runs WHERE status != 'DISPATCHED' AND execution_status = 'RUNNING' LIMIT 1"
            ).fetchone() is not None:
                conn.execute(
                    """
                    UPDATE trigger_runs
                    SET dispatch_status = CASE
                            WHEN status = 'FAILED' AND session_id = '' THEN 'DISPATCH_FAILED'
                            ELSE 'DISPATCHED'
                        END,
                        execution_status = CASE status
                            WHEN 'SUCCEEDED' THEN 'COMPLETED'
                            WHEN 'NEEDS_CONFIRMATION' THEN 'COMPLETED'
                            WHEN 'PARTIAL' THEN 'COMPLETED'
                            WHEN 'FAILED' THEN 'FAILED'
                            WHEN 'RECONCILE_REQUIRED' THEN 'INTERRUPTED'
                            WHEN 'SKIPPED' THEN 'SKIPPED'
                            ELSE execution_status
                        END
                    WHERE status != 'DISPATCHED' AND execution_status = 'RUNNING'
                    """
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS trigger_runs_trg_started_idx "
                "ON trigger_runs (trigger_id, started_at DESC)"
            )

    def _hydrate_failure_backoff_from_runs(self) -> None:
        """Restore per-trigger failure backoff streaks across restarts without cross-trigger starvation."""
        rows = self.store.connection.execute(
            """
            SELECT trigger_id, status, ts FROM (
                SELECT trigger_id,
                       status,
                       COALESCE(NULLIF(finished_at, ''), started_at) AS ts,
                       ROW_NUMBER() OVER (PARTITION BY trigger_id ORDER BY started_at DESC) AS _rn
                FROM trigger_runs
            )
            WHERE _rn <= 20
            ORDER BY trigger_id ASC, _rn ASC
            """
        ).fetchall()
        grouped: dict[str, list[tuple[str, str]]] = {}
        for r in rows:
            grouped.setdefault(str(r["trigger_id"]), []).append((str(r["status"]), str(r["ts"])))
        with self._lock:
            for tid, hist in grouped.items():
                streak = 0
                latest_fail_dt: datetime | None = None
                for st, ts in hist:
                    if st == "FAILED":
                        streak += 1
                        if latest_fail_dt is None:
                            latest_fail_dt = _parse_iso(ts)
                    elif st in {"SUCCEEDED", "NEEDS_CONFIRMATION", "PARTIAL"}:
                        break
                if streak > 0 and latest_fail_dt is not None:
                    self._consecutive_failures[tid] = streak
                    self._last_failure_at[tid] = latest_fail_dt

    def reconcile_orphaned_dispatched(
        self,
        *,
        actor: str = "startup_reconcile",
    ) -> list[dict[str, Any]]:
        """Mark crash-orphaned `DISPATCHED` trigger runs as `RECONCILE_REQUIRED`/`INTERRUPTED`.

        Must only be invoked by an instance holding the workspace writer lock.
        """
        now_iso = utc_now()
        reconciled: list[dict[str, Any]] = []
        with self.store.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM trigger_runs WHERE status = 'DISPATCHED' ORDER BY started_at ASC"
            ).fetchall()
            for r in rows:
                run_id = str(r["run_id"])
                trigger_id = str(r["trigger_id"])
                mission_id = str(r["mission_id"])
                conn.execute(
                    """
                    UPDATE trigger_runs
                    SET status = 'RECONCILE_REQUIRED',
                        execution_status = 'INTERRUPTED',
                        delivery_grade = CASE WHEN delivery_grade = '' THEN 'PARTIAL' ELSE delivery_grade END,
                        error = CASE WHEN error = '' THEN 'process_restarted_while_dispatched' ELSE error END,
                        finished_at = ?
                    WHERE run_id = ? AND status = 'DISPATCHED'
                    """,
                    (now_iso, run_id),
                )
                self.store.append_in_transaction(
                    aggregate_id=f"trigger:{trigger_id}",
                    execution_id=mission_id,
                    event_type="AuditNote",
                    actor=actor,
                    payload={
                        "kind": "trigger_run_orphaned_reconciled",
                        "run_id": run_id,
                        "trigger_id": trigger_id,
                        "mission_id": mission_id,
                        "reason": "process_restarted_while_dispatched",
                    },
                )
                reconciled.append(
                    {
                        "run_id": run_id,
                        "trigger_id": trigger_id,
                        "mission_id": mission_id,
                        "status": "RECONCILE_REQUIRED",
                        "execution_status": "INTERRUPTED",
                    }
                )
        return reconciled

    def _resolve_trigger_tz(self, plan: TriggerPlan | None) -> tzinfo:
        if plan is not None and plan.timezone.strip():
            return resolve_tzinfo(plan.timezone, fallback=self._tz)
        return self._tz

    def get_plan(self, trigger_id: str) -> TriggerPlan | None:
        row = self.store.connection.execute(
            "SELECT * FROM trigger_plans WHERE trigger_id = ?",
            (trigger_id,),
        ).fetchone()
        return TriggerPlan.from_row(row) if row is not None else None

    def list_runs(self, *, trigger_id: str = "", limit: int = 30) -> list[TriggerRunReceipt]:
        cap = max(1, min(200, int(limit)))
        if trigger_id:
            rows = self.store.connection.execute(
                "SELECT * FROM trigger_runs WHERE trigger_id = ? ORDER BY started_at DESC LIMIT ?",
                (trigger_id, cap),
            ).fetchall()
        else:
            rows = self.store.connection.execute(
                "SELECT * FROM trigger_runs ORDER BY started_at DESC LIMIT ?",
                (cap,),
            ).fetchall()
        return [TriggerRunReceipt.from_row(r) for r in rows]

    def describe_trigger(self, trigger: TriggerRecord) -> dict[str, Any]:
        plan = self.get_plan(trigger.trigger_id)
        recent = self.list_runs(trigger_id=trigger.trigger_id, limit=5)
        with self._lock:
            failures = self._consecutive_failures.get(trigger.trigger_id, 0)
        return {
            **trigger.to_dict(),
            "timezone": (plan.timezone if plan and plan.timezone else self.timezone_name),
            "plan": plan.to_dict() if plan is not None else None,
            "recent_runs": [r.to_dict() for r in recent],
            "last_run": recent[0].to_dict() if recent else None,
            "consecutive_failures": failures,
        }

    def describe_all_triggers(
        self,
        *,
        mission_id: str = "",
        recent_limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Batch-describe triggers in 3 bounded queries (eliminating 1+2N N+1 lookups)."""
        triggers = self.list_triggers(mission_id=mission_id)
        if not triggers:
            return []
        tids = [t.trigger_id for t in triggers]
        placeholders = ",".join("?" for _ in tids)
        cap = max(1, min(30, int(recent_limit)))

        plan_rows = self.store.connection.execute(
            f"SELECT * FROM trigger_plans WHERE trigger_id IN ({placeholders})",
            tuple(tids),
        ).fetchall()
        plans_by_tid = {str(r["trigger_id"]): TriggerPlan.from_row(r) for r in plan_rows}

        run_rows = self.store.connection.execute(
            f"""
            SELECT * FROM (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY trigger_id ORDER BY started_at DESC) AS _rn
                FROM trigger_runs
                WHERE trigger_id IN ({placeholders})
            )
            WHERE _rn <= ?
            ORDER BY trigger_id ASC, started_at DESC
            """,
            (*tids, cap),
        ).fetchall()
        runs_by_tid: dict[str, list[TriggerRunReceipt]] = {}
        for r in run_rows:
            rec = TriggerRunReceipt.from_row(r)
            runs_by_tid.setdefault(rec.trigger_id, []).append(rec)

        with self._lock:
            failures_snapshot = dict(self._consecutive_failures)

        result: list[dict[str, Any]] = []
        for trigger in triggers:
            plan = plans_by_tid.get(trigger.trigger_id)
            recent = runs_by_tid.get(trigger.trigger_id, [])
            result.append(
                {
                    **trigger.to_dict(),
                    "timezone": (plan.timezone if plan and plan.timezone else self.timezone_name),
                    "plan": plan.to_dict() if plan is not None else None,
                    "recent_runs": [r.to_dict() for r in recent],
                    "last_run": recent[0].to_dict() if recent else None,
                    "consecutive_failures": failures_snapshot.get(trigger.trigger_id, 0),
                }
            )
        return result

    def _pause_block_reason(self, mission_id: str) -> str:
        """Delegate pause-authority check to MissionManager so scheduler and session-start match."""
        return self.missions.pause_block_reason(mission_id)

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
        kind: TriggerKind | None = None,
        schedule_or_pattern: str = "",
        min_interval_sec: int | None = None,
        max_fires_per_day: int | None = None,
        enabled: bool = True,
        actor: str = "owner",
        template_id: str = "",
        name: str = "",
        timezone: str = "",
        task_goal: str = "",
        data_sources: Sequence[str] = (),
        output_path: str = "",
        completion_criteria: str = "",
        notify_mode: str = "",
        token_budget: int = 0,
    ) -> TriggerRecord:
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            raise TriggerError(f"unknown mission_id: {mission_id!r}")

        tpl = TASK_PLAN_TEMPLATES.get(str(template_id or "").strip())
        eff_kind = kind or (tpl["kind"] if tpl is not None else TriggerKind.CRON)
        spec = (schedule_or_pattern or (tpl["schedule_or_pattern"] if tpl is not None else "")).strip()
        if not spec:
            raise TriggerError("schedule_or_pattern must be non-empty")
        if eff_kind is TriggerKind.CRON:
            validate_cron_expression(spec)
        elif eff_kind is TriggerKind.INTERVAL:
            parse_interval_seconds(spec)

        eff_min_interval = (
            int(min_interval_sec)
            if min_interval_sec is not None
            else (int(tpl["min_interval_sec"]) if tpl is not None else 60)
        )
        eff_max_fires = (
            int(max_fires_per_day)
            if max_fires_per_day is not None
            else (int(tpl["max_fires_per_day"]) if tpl is not None else 24)
        )

        eff_tz_name = str(timezone or "").strip()
        if eff_tz_name:
            # Validate explicit timezone name early (allow 'UTC' and 'local')
            if eff_tz_name.upper() != "UTC" and eff_tz_name.lower() != "local":
                try:
                    ZoneInfo(eff_tz_name)
                except ZoneInfoNotFoundError as exc:
                    raise TriggerError(f"unknown timezone: {eff_tz_name!r}") from exc

        eff_tpl_id = str(template_id or "").strip() or ("custom" if (name or task_goal or output_path) else "")
        eff_name = str(name or (tpl["name"] if tpl is not None else "")).strip()[:100]
        eff_goal = str(task_goal or (tpl["task_goal"] if tpl is not None else "")).strip()[:600]
        eff_sources = tuple(
            str(s).strip()[:160]
            for s in (data_sources or (tpl["data_sources"] if tpl is not None else ()))
            if str(s).strip()
        )
        eff_out = str(output_path if output_path else (tpl["output_path"] if tpl is not None else "")).strip()[:240]
        eff_criteria = str(
            completion_criteria or (tpl["completion_criteria"] if tpl is not None else "")
        ).strip()[:400]
        eff_notify = str(
            notify_mode or (tpl["notify_mode"] if tpl is not None else "attention_only")
        ).strip().lower()
        if eff_notify not in {"always", "attention_only", "silent"}:
            eff_notify = "attention_only"
        eff_budget = max(0, int(token_budget or (tpl["token_budget"] if tpl is not None else 0)))

        now = utc_now()
        trig_tz = resolve_tzinfo(eff_tz_name, fallback=self._tz)
        today = datetime.now(UTC).astimezone(trig_tz).strftime("%Y-%m-%d")
        trigger_id = new_id("trg")
        initial_dedup = (
            compute_file_watch_digest(spec) if eff_kind is TriggerKind.FILE_WATCH else ""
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
                    eff_kind.value,
                    spec,
                    1 if enabled else 0,
                    max(0, eff_min_interval),
                    max(1, eff_max_fires),
                    today,
                    initial_dedup,
                    now,
                    now,
                ),
            )
            if eff_tpl_id or eff_tz_name or eff_name or eff_goal or eff_out or eff_criteria:
                conn.execute(
                    """
                    INSERT INTO trigger_plans (
                        trigger_id, template_id, name, timezone, task_goal,
                        data_sources_json, output_path, completion_criteria,
                        notify_mode, token_budget, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        trigger_id,
                        eff_tpl_id or "custom",
                        eff_name,
                        eff_tz_name,
                        eff_goal,
                        json.dumps(list(eff_sources), ensure_ascii=False),
                        eff_out,
                        eff_criteria,
                        eff_notify,
                        eff_budget,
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
                    "kind": eff_kind.value,
                    "schedule_or_pattern": spec,
                    "min_interval_sec": max(0, eff_min_interval),
                    "max_fires_per_day": max(1, eff_max_fires),
                    "template_id": eff_tpl_id or "custom",
                    "timezone": eff_tz_name or self.timezone_name,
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
        if not self._check_dispatch_ownership():
            return FireDecision(
                trigger_id=trigger.trigger_id,
                mission_id=trigger.mission_id,
                fired=False,
                reason="workspace_not_owned",
                dedup_key=dedup_key,
                fires_today=trigger.fires_today,
            )
        now_iso = now_dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        plan = self.get_plan(trigger.trigger_id)
        trig_tz = self._resolve_trigger_tz(plan)
        today = now_dt.astimezone(trig_tz).strftime("%Y-%m-%d")
        utc_today = now_iso[:10]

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
            if mission.status is RunState.RUNNING:
                return self._record_blocked(
                    trigger,
                    reason="mission_already_running",
                    dedup_key=dedup_key,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )
            if mission.status is RunState.AWAITING_APPROVAL:
                return self._record_blocked(
                    trigger,
                    reason="mission_awaiting_approval",
                    dedup_key=dedup_key,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )
            if mission.status is RunState.WAITING_EVENT:
                return self._record_blocked(
                    trigger,
                    reason="mission_waiting_event",
                    dedup_key=dedup_key,
                    now_dt=now_dt,
                    suppress_repeat_event=suppress_repeat_event,
                )
            if mission.status is RunState.PAUSED:
                pause_block = self._pause_block_reason(mission.mission_id)
                if pause_block:
                    return self._record_blocked(
                        trigger,
                        reason=pause_block,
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
            tokens_today = mission.tokens_used_today if mission.budget_day in {today, utc_today} else 0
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
                run_id = new_id("trun")
                conn.execute(
                    """
                    UPDATE triggers
                    SET fires_today = ?, budget_day = ?, last_fired_at = ?,
                        last_dedup_key = ?, updated_at = ?
                    WHERE trigger_id = ?
                    """,
                    (new_fires, today, now_iso, dedup_key, now_iso, live.trigger_id),
                )
                conn.execute(
                    """
                    INSERT INTO trigger_runs (
                        run_id, trigger_id, dedup_key, mission_id, session_id,
                        status, dispatch_status, execution_status,
                        delivery_grade, output_paths_json, summary, error,
                        started_at, finished_at
                    ) VALUES (?, ?, ?, ?, '', 'DISPATCHED', 'DISPATCHED', 'RUNNING', '', '[]', '', '', ?, '')
                    """,
                    (run_id, live.trigger_id, dedup_key[:128], live.mission_id, now_iso),
                )
                self.store.append_in_transaction(
                    aggregate_id=f"trigger:{live.trigger_id}",
                    execution_id=live.mission_id,
                    event_type="TriggerFired",
                    actor="trigger_daemon",
                    payload={
                        "run_id": run_id,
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

        dispatch_payload = {
            **event_payload,
            "_run_id": run_id,
            "_local_date": today,
            "_timezone": plan.timezone if plan and plan.timezone else self.timezone_name,
        }
        try:
            callback_result = self._on_fire(updated_trigger, dedup_key, dispatch_payload)
        except Exception as error:  # noqa: BLE001 - roll back fire count & activate persistent backoff
            self.record_run_outcome(
                run_id,
                ok=False,
                dispatch_status="DISPATCH_FAILED",
                execution_status="FAILED",
                error=f"callback_error: {error}",
                now_dt=now_dt,
                rollback_fire_count=True,
            )
            return FireDecision(
                trigger_id=trigger.trigger_id,
                mission_id=trigger.mission_id,
                fired=False,
                reason=f"callback_error: {error}",
                dedup_key=dedup_key,
                fires_today=max(0, new_fires - 1),
                run_id=run_id,
            )

        is_async = isinstance(callback_result, dict) and bool(callback_result.get("async"))
        if not is_async:
            # Synchronous callbacks that did not call record_run_outcome() settle immediately;
            # async callbacks MUST keep `_consecutive_failures` intact until record_run_outcome() runs!
            row_after = self.store.connection.execute(
                "SELECT status FROM trigger_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if row_after is not None and str(row_after["status"]) == "DISPATCHED":
                self.record_run_outcome(
                    run_id,
                    ok=True,
                    execution_status="COMPLETED",
                    now_dt=now_dt,
                )
        return FireDecision(
            trigger_id=trigger.trigger_id,
            mission_id=trigger.mission_id,
            fired=True,
            reason="fired",
            dedup_key=dedup_key,
            fires_today=new_fires,
            run_id=run_id,
        )

    def record_run_outcome(
        self,
        run_id: str,
        *,
        ok: bool,
        session_id: str = "",
        dispatch_status: str = "",
        execution_status: str = "",
        delivery_grade: str = "",
        output_paths: Sequence[str] = (),
        summary: str = "",
        error: str = "",
        now_dt: datetime | None = None,
        rollback_fire_count: bool = True,
        skipped: bool = False,
    ) -> TriggerRunReceipt | None:
        """Finalize a dispatched trigger run receipt with separated dispatch/execution/delivery state."""
        eff_now = now_dt or datetime.now(UTC)
        now_iso = eff_now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        grade_clean = str(delivery_grade or "").strip().upper()[:40]
        if skipped or str(execution_status or "").strip().upper() == "SKIPPED":
            final_status = "SKIPPED"
            eff_exec_status = "SKIPPED"
        elif not ok:
            final_status = "FAILED"
            eff_exec_status = str(execution_status or "FAILED").strip().upper()[:40]
        else:
            eff_exec_status = str(execution_status or "COMPLETED").strip().upper()[:40]
            if grade_clean == "PARTIAL":
                final_status = "PARTIAL"
            elif grade_clean == "NEEDS_CONFIRMATION":
                final_status = "NEEDS_CONFIRMATION"
            else:
                final_status = "SUCCEEDED"
        eff_dispatch = str(dispatch_status or "").strip().upper()[:40]
        clean_paths = [str(p).strip() for p in output_paths if str(p).strip()][:16]
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM trigger_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if row is None:
                return None
            prev_status = str(row["status"])
            trigger_id = str(row["trigger_id"])
            conn.execute(
                """
                UPDATE trigger_runs
                SET status = ?,
                    dispatch_status = CASE WHEN ? != '' THEN ? ELSE dispatch_status END,
                    execution_status = ?,
                    session_id = CASE WHEN ? != '' THEN ? ELSE session_id END,
                    delivery_grade = ?,
                    output_paths_json = ?,
                    summary = ?,
                    error = ?,
                    finished_at = ?
                WHERE run_id = ?
                """,
                (
                    final_status,
                    eff_dispatch,
                    eff_dispatch,
                    eff_exec_status,
                    session_id,
                    session_id,
                    grade_clean,
                    json.dumps(clean_paths, ensure_ascii=False),
                    str(summary or "")[:400],
                    str(error or "")[:400],
                    now_iso,
                    run_id,
                ),
            )
            if (not ok or final_status == "SKIPPED") and rollback_fire_count and prev_status == "DISPATCHED":
                # Do NOT count failed or skipped launches as completed daily executions.
                conn.execute(
                    """
                    UPDATE triggers
                    SET fires_today = CASE WHEN fires_today > 0 THEN fires_today - 1 ELSE 0 END,
                        updated_at = ?
                    WHERE trigger_id = ?
                    """,
                    (now_iso, trigger_id),
                )
            updated_row = conn.execute(
                "SELECT * FROM trigger_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()

        if final_status != "SKIPPED":
            with self._lock:
                if ok:
                    self._consecutive_failures.pop(trigger_id, None)
                    self._last_failure_at.pop(trigger_id, None)
                    for k in [k for k in self._blocked_cooldown if k[0] == trigger_id]:
                        self._blocked_cooldown.pop(k, None)
                else:
                    self._consecutive_failures[trigger_id] = self._consecutive_failures.get(trigger_id, 0) + 1
                    self._last_failure_at[trigger_id] = eff_now
        return TriggerRunReceipt.from_row(updated_row) if updated_row is not None else None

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
        if not self._check_dispatch_ownership():
            return []
        now_dt = _parse_iso(now_iso or utc_now()) or datetime.now(UTC)
        decisions: list[FireDecision] = []
        for trigger in self.list_triggers():
            if not trigger.enabled or trigger.kind is TriggerKind.WEBHOOK:
                continue
            if trigger.kind is TriggerKind.CRON:
                plan = self.get_plan(trigger.trigger_id)
                trig_tz = self._resolve_trigger_tz(plan)
                if not cron_matches(trigger.schedule_or_pattern, now_dt, tz=trig_tz):
                    continue
                minute_bucket = now_dt.astimezone(trig_tz).strftime("%Y-%m-%dT%H:%M")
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
        if not self.kill_switch_active and self._on_tick_hook is not None:
            decisions.extend(self._on_tick_hook(now_dt))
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
