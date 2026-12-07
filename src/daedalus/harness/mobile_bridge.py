# ruff: noqa: RUF001
"""Android Companion Bridge: notification capture, share intake tracking, and
approval-gated cross-app accessibility action queue.

Persists state in `<workspace_root>/mobile/mobile.db` (WAL) so core schema v8 stays untouched.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.radar import ActivityRadar, _clean_snippet, _to_local_day_and_utc_iso

_ACTION_KINDS = frozenset(
    {"open_app", "share_text", "tap_text", "input_text", "scroll", "global_back", "read_screen_summary"}
)
_READ_ONLY_ACTIONS = frozenset({"read_screen_summary", "open_app"})
_ACTION_STATUSES = frozenset({"AWAITING_APPROVAL", "APPROVED", "EXECUTED", "REJECTED", "FAILED"})
_ACTIONABLE_HINTS = ("待办", "审批", "确认", "请假", "报销", "会议", "deadline", "urgent", "urgent:", "todo", "提醒", "@你", "提到你")


class MobileBridgeError(DaedalusError):
    """Raised on invalid mobile bridge requests."""

    code = "mobile_bridge_error"


class MobileNotFoundError(MobileBridgeError):
    """Raised when a mobile action record is not found."""

    code = "mobile_not_found"


class MobileBridge:
    """Thread-safe SQLite store coordinating Android companion events & gated actions."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        scrubber: Callable[[str], str] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self._scrub = scrubber or (lambda s: s)
        self._mobile_dir = self.workspace_root / "mobile"
        self._mobile_dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self._mobile_dir / "mobile.db"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mobile_actions (
                    action_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL DEFAULT 'android-default',
                    target_app TEXT NOT NULL,
                    action_kind TEXT NOT NULL
                        CHECK (action_kind IN ('open_app','share_text','tap_text','input_text','scroll','global_back','read_screen_summary')),
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    reason TEXT NOT NULL DEFAULT '',
                    risk_level TEXT NOT NULL DEFAULT 'external_mutating',
                    status TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL'
                        CHECK (status IN ('AWAITING_APPROVAL','APPROVED','EXECUTED','REJECTED','FAILED')),
                    approved_by TEXT NOT NULL DEFAULT '',
                    result_summary TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS mobile_actions_status_idx ON mobile_actions (status, updated_at)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mobile_notifications (
                    notif_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL DEFAULT 'android-default',
                    app_package TEXT NOT NULL,
                    app_label TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    body TEXT NOT NULL DEFAULT '',
                    day_iso TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    radar_item_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS mobile_notif_day_idx ON mobile_notifications (day_iso, app_package)"
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _scrub_clean(self, value: str, max_len: int = 240) -> str:
        return _clean_snippet(self._scrub(str(value or "")), max_len)

    @staticmethod
    def _row_to_action(row: sqlite3.Row) -> dict[str, Any]:
        try:
            payload = json.loads(str(row["payload_json"] or "{}"))
            if not isinstance(payload, dict):
                payload = {}
        except json.JSONDecodeError:
            payload = {}
        return {
            "action_id": str(row["action_id"]),
            "device_id": str(row["device_id"]),
            "target_app": str(row["target_app"]),
            "action_kind": str(row["action_kind"]),
            "payload": payload,
            "reason": str(row["reason"]),
            "risk_level": str(row["risk_level"]),
            "status": str(row["status"]),
            "approved_by": str(row["approved_by"] or ""),
            "result_summary": str(row["result_summary"] or ""),
            "error": str(row["error"] or ""),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    # ------------------------------------------------------------------ notifications
    def ingest_notification(
        self,
        *,
        device_id: str = "android-default",
        app_package: str,
        app_label: str = "",
        title: str,
        body: str = "",
        posted_at: str = "",
        radar: ActivityRadar | None = None,
    ) -> dict[str, Any]:
        pkg = str(app_package or "").strip()[:120]
        if not pkg:
            raise MobileBridgeError("app_package 不能为空")
        clean_title = self._scrub_clean(title, 120)
        clean_body = self._scrub_clean(body, 220)
        combined = (clean_title + " " + clean_body).strip()
        if len(combined) < 4:
            return {"captured": False, "reason": "trivial_empty"}

        label = self._scrub_clean(app_label.strip() or pkg.rsplit(".", 1)[-1], 48)
        day_iso, obs_utc = _to_local_day_and_utc_iso(posted_at)
        dedup_seed = f"{pkg}:{clean_title}:{day_iso}"
        notif_id = "notif_" + hashlib.sha256(dedup_seed.encode("utf-8")).hexdigest()[:16]
        low_text = combined.lower()
        is_actionable = any(tok in low_text for tok in _ACTIONABLE_HINTS)

        radar_item_id = ""
        if radar is not None:
            r_item = radar.ingest_item(
                title=f"[{label}] {clean_title}"[:120],
                summary=clean_body or clean_title,
                status="attention" if is_actionable else "completed",
                outcome="手机通知 · 建议留意/跟进" if is_actionable else "手机通知摘要已归档",
                deliverables=[],
                source_kind="local_agent",
                source_label=f"📱 {label}",
                ref_id=notif_id,
                workspace_path=pkg,
                day_iso=day_iso,
            )
            radar_item_id = str(r_item["item_id"])

        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO mobile_notifications (
                    notif_id, device_id, app_package, app_label, title, body,
                    day_iso, observed_at, radar_item_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(notif_id) DO UPDATE SET
                    body = excluded.body,
                    observed_at = excluded.observed_at,
                    radar_item_id = excluded.radar_item_id
                """,
                (
                    notif_id,
                    str(device_id or "android-default")[:64],
                    pkg,
                    label,
                    clean_title,
                    clean_body,
                    day_iso,
                    obs_utc,
                    radar_item_id,
                    now,
                ),
            )

        return {
            "captured": True,
            "notif_id": notif_id,
            "day_iso": day_iso,
            "actionable": is_actionable,
            "radar_item_id": radar_item_id,
        }

    # ------------------------------------------------------------------ cross-app actions
    def queue_action(
        self,
        *,
        target_app: str,
        action_kind: str,
        payload: dict[str, Any] | None = None,
        reason: str = "",
        device_id: str = "android-default",
        auto_approve_readonly: bool = True,
    ) -> dict[str, Any]:
        app_name = self._scrub_clean(target_app, 80)
        if not app_name:
            raise MobileBridgeError("target_app 不能为空")
        kind = str(action_kind or "").strip()
        if kind not in _ACTION_KINDS:
            raise MobileBridgeError(f"不支持的跨 App 动作类型：{kind!r}")

        is_ro = kind in _READ_ONLY_ACTIONS
        risk = "read_only" if is_ro else "external_mutating"
        status = "APPROVED" if (is_ro and auto_approve_readonly) else "AWAITING_APPROVAL"
        clean_payload = {
            str(k)[:40]: (self._scrub_clean(str(v), 400) if isinstance(v, str) else v)
            for k, v in (payload or {}).items()
        }
        now = utc_now()
        action_id = new_id("mact")
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO mobile_actions (
                    action_id, device_id, target_app, action_kind, payload_json,
                    reason, risk_level, status, approved_by, result_summary, error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?)
                """,
                (
                    action_id,
                    str(device_id or "android-default")[:64],
                    app_name,
                    kind,
                    json.dumps(clean_payload, ensure_ascii=False),
                    self._scrub_clean(reason, 200),
                    risk,
                    status,
                    "auto_readonly" if status == "APPROVED" else "",
                    now,
                    now,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
        assert row is not None
        return self._row_to_action(row)

    def get_action(self, action_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
        return self._row_to_action(row) if row is not None else None

    def list_actions(self, *, status: str = "", limit: int = 40) -> list[dict[str, Any]]:
        clean_status = str(status or "").strip().upper()
        if clean_status and clean_status not in _ACTION_STATUSES:
            raise MobileBridgeError(f"无效动作状态：{clean_status!r}")
        with self._lock:
            if clean_status:
                rows = self._conn.execute(
                    "SELECT * FROM mobile_actions WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (clean_status, max(1, min(200, int(limit)))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM mobile_actions ORDER BY updated_at DESC LIMIT ?",
                    (max(1, min(200, int(limit))),),
                ).fetchall()
        return [self._row_to_action(r) for r in rows]

    def approve_action(self, action_id: str, *, approved_by: str = "owner") -> dict[str, Any]:
        existing = self.get_action(action_id)
        if existing is None:
            raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
        if existing["status"] not in {"AWAITING_APPROVAL", "APPROVED"}:
            raise MobileBridgeError(f"动作状态 {existing['status']} 不可批准")
        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE mobile_actions SET status = 'APPROVED', approved_by = ?, updated_at = ? WHERE action_id = ?",
                (self._scrub_clean(approved_by or "owner", 60), now, action_id),
            )
        updated = self.get_action(action_id)
        assert updated is not None
        return updated

    def reject_action(self, action_id: str, *, rejected_by: str = "owner", reason: str = "") -> dict[str, Any]:
        existing = self.get_action(action_id)
        if existing is None:
            raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE mobile_actions SET status = 'REJECTED', error = ?, approved_by = ?, updated_at = ? WHERE action_id = ?",
                (
                    self._scrub_clean(reason or "rejected_by_owner", 160),
                    self._scrub_clean(rejected_by or "owner", 60),
                    now,
                    action_id,
                ),
            )
        updated = self.get_action(action_id)
        assert updated is not None
        return updated

    def report_action_result(
        self,
        action_id: str,
        *,
        ok: bool,
        result_summary: str = "",
        error: str = "",
        radar: ActivityRadar | None = None,
    ) -> dict[str, Any]:
        existing = self.get_action(action_id)
        if existing is None:
            raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
        if existing["status"] != "APPROVED":
            raise MobileBridgeError("仅已批准（APPROVED）的动作允许上报执行结果")
        next_status = "EXECUTED" if ok else "FAILED"
        safe_res = self._scrub_clean(result_summary, 220)
        safe_err = self._scrub_clean(error, 200)
        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE mobile_actions
                SET status = ?, result_summary = ?, error = ?, updated_at = ?
                WHERE action_id = ?
                """,
                (next_status, safe_res, safe_err, now, action_id),
            )
        updated = self.get_action(action_id)
        assert updated is not None
        if radar is not None:
            radar.ingest_item(
                title=f"[跨 App · {updated['target_app']}] {updated['action_kind']}",
                summary=updated["reason"] or safe_res or updated["target_app"],
                status="completed" if ok else "attention",
                outcome=safe_res or ("已完成跨 App 执行" if ok else ("执行失败：" + safe_err)),
                source_kind="local_agent",
                source_label="📱 无障碍助手",
                ref_id=action_id,
            )
        return updated
