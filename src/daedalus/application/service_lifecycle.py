# ruff: noqa: RUF001
"""Cooperative stops and lightweight local service session lifecycle."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.infrastructure.knowledge import atomic_json
from daedalus.infrastructure.redact import redact_text

_STOP: ContextVar[threading.Event | None] = ContextVar("service_stop", default=None)
TERMINAL_RUNS = {"COMPLETED", "FAILED", "PARTIAL_FAILURE", "CANCELLED", "ROLLED_BACK"}


@contextmanager
def cooperative_stop(signal: threading.Event):
    token = _STOP.set(signal)
    try:
        yield
    finally:
        _STOP.reset(token)


def stop_requested() -> bool:
    signal = _STOP.get()
    return signal is not None and signal.is_set()


class ServiceLifecycle:
    """Tracks daemon session metadata and safe SQLite checkpoint snapshots."""

    def __init__(self, store, workspace: Path):
        self.store = store
        self.path = workspace / ".service" / "session.json"
        self.session_id = new_id("session")
        self.lock = threading.RLock()
        try:
            self.previous = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.previous = {}
        self.record = {
            "session_id": self.session_id,
            "started_at": utc_now(),
            "status": "running",
            "note": "",
            "automatic_resume": False,
        }
        self.startup_runs = [str(r["run_id"]) for r in store.list_runs() if r["status"] not in TERMINAL_RUNS]
        atomic_json(self.path, self.record)

    def stopping(self, note: str = "用户关闭服务"):
        with self.lock:
            if self.record["status"] != "running":
                return
            self.record.update(status="stopping", note=redact_text(note)[:2000], stop_requested_at=utc_now())
            atomic_json(self.path, self.record)

    def _unfinished_missions(self, active: set[str] = frozenset()) -> list[dict]:  # type: ignore[assignment]
        try:
            rows = self.store.connection.execute(
                """
                SELECT mission_id, title, status, updated_at
                FROM missions
                WHERE status IN ('RUNNING', 'PAUSED', 'AWAITING_APPROVAL', 'WAITING_EVENT')
                ORDER BY updated_at DESC
                LIMIT 20
                """
            ).fetchall()
        except (sqlite3.OperationalError, AttributeError):
            return []
        reminders: list[dict] = []
        for row in rows:
            mid = str(row["mission_id"])
            if mid in active:
                continue
            reminders.append(
                {
                    "mission_id": mid,
                    "run_id": mid,
                    "title": str(row["title"] or ""),
                    "status": str(row["status"] or ""),
                    "updated_at": str(row["updated_at"] or ""),
                }
            )
        return reminders

    def stopped(self):
        with self.lock:
            unfinished = [str(r["run_id"]) for r in self.store.list_runs() if r["status"] not in TERMINAL_RUNS]
            unfinished.extend(m["mission_id"] for m in self._unfinished_missions() if m["mission_id"] not in unfinished)
            self.record["unfinished_runs"] = unfinished
            if self.record["unfinished_runs"] or not self.store.path.is_file():
                from daedalus.application.backup import _verify

                snapshot = self.path.parent / "checkpoints" / (self.session_id + ".sqlite")
                snapshot.parent.mkdir(parents=True, exist_ok=True)
                with sqlite3.connect(snapshot) as destination:
                    self.store.connection.backup(destination)
                snapshot.chmod(0o600)
                if not _verify(snapshot).verified:
                    raise DaedalusError("断点数据库副本未通过一致性检查，不能报告保存成功")
                self.record["checkpoint_snapshot"] = str(snapshot)
            self.record.update(status="stopped", stopped_at=utc_now(), checkpoint_saved=True)
            atomic_json(self.path, self.record)

    def describe(self, active=()) -> dict:
        active_ids = {str(x) for x in active}
        return {
            **self.record,
            "previous_session": self.previous,
            "reminders": self._unfinished_missions(active_ids),
            "policy": "启动仅提醒；中断任务需人工审查后显式继续",
        }
