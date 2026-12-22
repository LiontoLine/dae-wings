"""Android Companion Bridge: notification capture, share intake tracking, and
approval-gated cross-app accessibility action queue.

Persists state in `<workspace_root>/mobile/mobile.db` (WAL) so core schema v8 stays untouched.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.radar import ActivityRadar, _clean_snippet, _to_local_day_and_utc_iso

_ACTION_KINDS = frozenset({"open_app", "share_text", "tap_text", "input_text", "scroll", "global_back", "read_screen_summary"})
_READ_ONLY_ACTIONS = frozenset({"read_screen_summary", "open_app"})
_ACTION_STATUSES = frozenset({"AWAITING_APPROVAL", "APPROVED", "CLAIMED", "EXECUTED", "REJECTED", "FAILED", "RECONCILE_REQUIRED"})
_ACTIONABLE_HINTS = (
    "待办",
    "审批",
    "确认",
    "请假",
    "报销",
    "会议",
    "deadline",
    "urgent",
    "urgent:",
    "todo",
    "提醒",
    "@你",
    "提到你",
)


class MobileBridgeError(DaedalusError):
    """Raised on invalid mobile bridge requests."""

    code = "mobile_bridge_error"


class MobileNotFoundError(MobileBridgeError):
    """Raised when a mobile action record is not found."""

    code = "mobile_not_found"


class MobileConflictError(MobileBridgeError):
    """Raised on concurrent or illegal mobile action state transitions (HTTP 409)."""

    code = "mobile_conflict"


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
        if os.name == "posix":
            with suppress(OSError):
                os.chmod(self._mobile_dir, 0o700)
        self._db_path = self._mobile_dir / "mobile.db"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), timeout=5.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._init_schema()
        if os.name == "posix":
            for target in (
                self._db_path,
                self._db_path.with_name(self._db_path.name + "-wal"),
                self._db_path.with_name(self._db_path.name + "-shm"),
            ):
                if target.is_file():
                    with suppress(OSError):
                        os.chmod(target, 0o600)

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
                        CHECK (status IN ('AWAITING_APPROVAL','APPROVED','CLAIMED','EXECUTED','REJECTED','FAILED','RECONCILE_REQUIRED')),
                    approved_by TEXT NOT NULL DEFAULT '',
                    claimed_by_device_id TEXT NOT NULL DEFAULT '',
                    claim_token TEXT NOT NULL DEFAULT '',
                    claimed_at TEXT NOT NULL DEFAULT '',
                    lease_expires_at TEXT NOT NULL DEFAULT '',
                    result_summary TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            ddl_row = self._conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mobile_actions'").fetchone()
            ddl_sql = str(ddl_row["sql"] or "") if ddl_row is not None else ""
            if "RECONCILE_REQUIRED" not in ddl_sql or "claim_token" not in ddl_sql:
                cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(mobile_actions)").fetchall()}
                self._conn.execute(
                    """
                    CREATE TABLE mobile_actions_v2 (
                        action_id TEXT PRIMARY KEY,
                        device_id TEXT NOT NULL DEFAULT 'android-default',
                        target_app TEXT NOT NULL,
                        action_kind TEXT NOT NULL
                            CHECK (action_kind IN ('open_app','share_text','tap_text','input_text','scroll','global_back','read_screen_summary')),
                        payload_json TEXT NOT NULL DEFAULT '{}',
                        reason TEXT NOT NULL DEFAULT '',
                        risk_level TEXT NOT NULL DEFAULT 'external_mutating',
                        status TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL'
                            CHECK (status IN ('AWAITING_APPROVAL','APPROVED','CLAIMED','EXECUTED','REJECTED','FAILED','RECONCILE_REQUIRED')),
                        approved_by TEXT NOT NULL DEFAULT '',
                        claimed_by_device_id TEXT NOT NULL DEFAULT '',
                        claim_token TEXT NOT NULL DEFAULT '',
                        claimed_at TEXT NOT NULL DEFAULT '',
                        lease_expires_at TEXT NOT NULL DEFAULT '',
                        result_summary TEXT NOT NULL DEFAULT '',
                        error TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                claimed_dev_expr = "claimed_by_device_id" if "claimed_by_device_id" in cols else "''"
                claim_tok_expr = "claim_token" if "claim_token" in cols else "''"
                claimed_at_expr = "claimed_at" if "claimed_at" in cols else "''"
                lease_exp_expr = "lease_expires_at" if "lease_expires_at" in cols else "''"
                self._conn.execute(
                    f"""
                    INSERT INTO mobile_actions_v2 (
                        action_id, device_id, target_app, action_kind, payload_json,
                        reason, risk_level, status, approved_by,
                        claimed_by_device_id, claim_token, claimed_at, lease_expires_at,
                        result_summary, error, created_at, updated_at
                    )
                    SELECT
                        action_id, device_id, target_app, action_kind, payload_json,
                        reason, risk_level, status, approved_by,
                        {claimed_dev_expr}, {claim_tok_expr}, {claimed_at_expr}, {lease_exp_expr},
                        result_summary, error, created_at, updated_at
                    FROM mobile_actions
                    """
                )
                self._conn.execute("DROP TABLE mobile_actions")
                self._conn.execute("ALTER TABLE mobile_actions_v2 RENAME TO mobile_actions")
            post_cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(mobile_actions)").fetchall()}
            if "attempt_no" not in post_cols:
                self._conn.execute("ALTER TABLE mobile_actions ADD COLUMN attempt_no INTEGER NOT NULL DEFAULT 1")
            self._conn.execute("CREATE INDEX IF NOT EXISTS mobile_actions_status_idx ON mobile_actions (status, updated_at)")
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
            self._conn.execute("CREATE INDEX IF NOT EXISTS mobile_notif_day_idx ON mobile_notifications (day_iso, app_package)")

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
        attempt_no = max(1, int(row["attempt_no"] or 1)) if "attempt_no" in set(row.keys()) else 1
        action_id = str(row["action_id"])
        return {
            "action_id": action_id,
            "attempt_no": attempt_no,
            "attempt_id": f"{action_id}:att{attempt_no}",
            "device_id": str(row["device_id"]),
            "target_app": str(row["target_app"]),
            "action_kind": str(row["action_kind"]),
            "payload": payload,
            "reason": str(row["reason"]),
            "risk_level": str(row["risk_level"]),
            "status": str(row["status"]),
            "approved_by": str(row["approved_by"] or ""),
            "claimed_by_device_id": str(row["claimed_by_device_id"] or ""),
            "claim_token": str(row["claim_token"] or ""),
            "claimed_at": str(row["claimed_at"] or ""),
            "lease_expires_at": str(row["lease_expires_at"] or ""),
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
        clean_payload = {str(k)[:40]: (self._scrub_clean(str(v), 400) if isinstance(v, str) else v) for k, v in (payload or {}).items()}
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

    def _sweep_expired_claims_in_tx(self, now_str: str = "") -> int:
        """Authoritative lease expiry sweep: expired CLAIMED rows transition to RECONCILE_REQUIRED."""
        ts = str(now_str or "").strip() or utc_now()
        cur = self._conn.execute(
            """
            UPDATE mobile_actions
            SET status = 'RECONCILE_REQUIRED',
                error = CASE WHEN error = '' THEN 'claim_lease_expired_outcome_unknown' ELSE error END,
                updated_at = ?
            WHERE status = 'CLAIMED' AND lease_expires_at != '' AND lease_expires_at < ?
            """,
            (ts, ts),
        )
        return int(cur.rowcount or 0)

    def get_action(self, action_id: str, *, now_iso: str = "") -> dict[str, Any] | None:
        with self._lock, self._conn:
            self._sweep_expired_claims_in_tx(now_iso)
            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
        return self._row_to_action(row) if row is not None else None

    def list_actions(
        self,
        *,
        status: str = "",
        limit: int = 40,
        now_iso: str = "",
    ) -> list[dict[str, Any]]:
        clean_status = str(status or "").strip().upper()
        if clean_status and clean_status not in _ACTION_STATUSES:
            raise MobileBridgeError(f"无效动作状态：{clean_status!r}")
        with self._lock, self._conn:
            self._sweep_expired_claims_in_tx(now_iso)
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
        now = utc_now()
        clean_actor = self._scrub_clean(approved_by or "owner", 60)
        with self._lock, self._conn:
            self._sweep_expired_claims_in_tx(now)
            cur = self._conn.execute(
                """
                UPDATE mobile_actions
                SET status = 'APPROVED', approved_by = ?, updated_at = ?
                WHERE action_id = ? AND status IN ('AWAITING_APPROVAL', 'APPROVED')
                """,
                (clean_actor, now, action_id),
            )
            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
            if cur.rowcount == 0:
                raise MobileConflictError(f"动作状态 {row['status']} 不可批准")
            return self._row_to_action(row)

    def reject_action(
        self,
        action_id: str,
        *,
        rejected_by: str = "owner",
        reason: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        clean_reason = self._scrub_clean(reason or "rejected_by_owner", 160)
        clean_actor = self._scrub_clean(rejected_by or "owner", 60)
        with self._lock, self._conn:
            self._sweep_expired_claims_in_tx(now)
            cur = self._conn.execute(
                """
                UPDATE mobile_actions
                SET status = 'REJECTED', error = ?, approved_by = ?, updated_at = ?
                WHERE action_id = ? AND status IN ('AWAITING_APPROVAL', 'APPROVED')
                """,
                (clean_reason, clean_actor, now, action_id),
            )
            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
            if cur.rowcount == 0:
                if str(row["status"]) == "REJECTED":
                    return self._row_to_action(row)
                raise MobileConflictError(f"动作状态 {row['status']} 不可拒绝")
            return self._row_to_action(row)

    def claim_next_actions(
        self,
        *,
        device_id: str,
        limit: int = 5,
        lease_sec: int = 90,
        now_iso: str = "",
    ) -> list[dict[str, Any]]:
        """Atomically claim APPROVED actions for one specific device; expired leases move to RECONCILE_REQUIRED."""
        clean_device = str(device_id or "").strip()[:64]
        if not clean_device:
            raise MobileBridgeError("领取动作必须提供 device_id")
        now_str = now_iso.strip() or utc_now()
        try:
            now_dt = datetime.fromisoformat(now_str.replace("Z", "+00:00"))
        except ValueError:
            now_dt = datetime.now(UTC)
            now_str = utc_now()
        bounded_lease = max(10, min(600, int(lease_sec)))
        lease_until = (now_dt + timedelta(seconds=bounded_lease)).isoformat().replace("+00:00", "Z")
        bounded_limit = max(1, min(20, int(limit)))

        claimed_rows: list[dict[str, Any]] = []
        with self._lock, self._conn:
            # Never auto-requeue expired CLAIMED intents (execution may have happened on device).
            self._sweep_expired_claims_in_tx(now_str)
            candidates = self._conn.execute(
                """
                SELECT action_id FROM mobile_actions
                WHERE status = 'APPROVED'
                  AND (device_id = '' OR device_id = 'android-default' OR device_id = ?)
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (clean_device, bounded_limit),
            ).fetchall()
            for cand in candidates:
                aid = str(cand["action_id"])
                token = new_id("mclaim")
                cur = self._conn.execute(
                    """
                    UPDATE mobile_actions
                    SET status = 'CLAIMED',
                        claimed_by_device_id = ?,
                        claim_token = ?,
                        claimed_at = ?,
                        lease_expires_at = ?,
                        updated_at = ?
                    WHERE action_id = ? AND status = 'APPROVED'
                    """,
                    (clean_device, token, now_str, lease_until, now_str, aid),
                )
                if cur.rowcount == 1:
                    row = self._conn.execute(
                        "SELECT * FROM mobile_actions WHERE action_id = ?",
                        (aid,),
                    ).fetchone()
                    if row is not None:
                        claimed_rows.append(self._row_to_action(row))
        return claimed_rows

    def report_action_result(
        self,
        action_id: str,
        *,
        ok: bool,
        result_summary: str = "",
        error: str = "",
        claim_token: str = "",
        device_id: str = "",
        attempt_id: str = "",
        radar: ActivityRadar | None = None,
    ) -> dict[str, Any]:
        clean_tok = str(claim_token or "").strip()
        clean_dev = str(device_id or "").strip()[:64]
        clean_att = str(attempt_id or "").strip()[:96]
        next_status = "EXECUTED" if ok else "FAILED"
        safe_res = self._scrub_clean(result_summary, 500)
        safe_err = self._scrub_clean(error, 300)
        now = utc_now()
        transitioned = False

        with self._lock, self._conn:
            self._sweep_expired_claims_in_tx(now)
            existing_row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if existing_row is None:
                raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")

            existing = self._row_to_action(existing_row)
            cur_status = existing["status"]
            if clean_att and clean_att != existing["attempt_id"]:
                raise MobileConflictError(f"attempt_id 不匹配（上报={clean_att!r}，当前={existing['attempt_id']!r}），拒绝跨批次覆盖")

            # Idempotent duplicate result callback after network retry (never double-ingests radar)
            if cur_status in {"EXECUTED", "FAILED"}:
                tok_matches = (clean_tok and clean_tok == existing["claim_token"]) or (not clean_tok and not existing["claim_token"])
                dev_matches = not existing["claimed_by_device_id"] or (clean_dev and clean_dev == existing["claimed_by_device_id"])
                if tok_matches and dev_matches:
                    return existing
                raise MobileConflictError(f"动作已处于终态 {cur_status}，拒绝不匹配的重复上报")

            if cur_status in {"CLAIMED", "RECONCILE_REQUIRED"}:
                if existing["claim_token"] and clean_tok != existing["claim_token"]:
                    raise MobileConflictError("claim_token 不匹配，拒绝上报该动作执行结果")
                if existing["claimed_by_device_id"] and clean_dev != existing["claimed_by_device_id"]:
                    raise MobileConflictError("device_id 缺失或与领取设备不一致，拒绝上报")
                cur = self._conn.execute(
                    """
                    UPDATE mobile_actions
                    SET status = ?, result_summary = ?, error = ?, updated_at = ?
                    WHERE action_id = ?
                      AND status IN ('CLAIMED', 'RECONCILE_REQUIRED')
                      AND claim_token = ?
                      AND (claimed_by_device_id = '' OR claimed_by_device_id = ?)
                    """,
                    (
                        next_status,
                        safe_res,
                        safe_err,
                        now,
                        action_id,
                        existing["claim_token"],
                        existing["claimed_by_device_id"] or clean_dev,
                    ),
                )
            elif cur_status == "APPROVED":
                if clean_tok:
                    raise MobileConflictError("动作尚未领取，不可携带 claim_token 上报")
                if existing["device_id"] not in {"", "android-default"} and clean_dev and clean_dev != existing["device_id"]:
                    raise MobileConflictError("device_id 与目标设备不一致，拒绝上报")
                cur = self._conn.execute(
                    """
                    UPDATE mobile_actions
                    SET status = ?, result_summary = ?, error = ?, updated_at = ?
                    WHERE action_id = ? AND status = 'APPROVED' AND claim_token = ''
                    """,
                    (next_status, safe_res, safe_err, now, action_id),
                )
            elif cur_status == "AWAITING_APPROVAL":
                raise MobileBridgeError(f"状态 {cur_status} 不允许上报执行结果")
            else:
                raise MobileConflictError(f"状态 {cur_status} 不允许上报执行结果")

            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            assert row is not None
            updated = self._row_to_action(row)
            if cur.rowcount == 1:
                transitioned = True
            else:
                # Concurrent winner finalized the row first
                if updated["status"] in {"EXECUTED", "FAILED"} and clean_tok and clean_tok == updated["claim_token"]:
                    return updated
                raise MobileConflictError(f"动作状态已变更为 {updated['status']}，拒绝并发覆盖")

        if transitioned and radar is not None:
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

    def resolve_reconcile_action(
        self,
        action_id: str,
        *,
        outcome: str,
        actor: str = "owner",
        note: str = "",
        expected_claim_token: str = "",
    ) -> dict[str, Any]:
        """Atomically reconcile a RECONCILE_REQUIRED action without overwriting terminal states."""
        clean_outcome = str(outcome or "").strip().upper()
        if clean_outcome not in {"EXECUTED", "FAILED", "REAPPROVE"}:
            raise MobileBridgeError(f"无效核对结论：{outcome!r}")
        now = utc_now()
        safe_note = self._scrub_clean(note or f"reconciled:{clean_outcome.lower()}", 200)
        clean_actor = self._scrub_clean(actor or "owner", 60)
        clean_expected_tok = str(expected_claim_token or "").strip()

        with self._lock, self._conn:
            self._sweep_expired_claims_in_tx(now)
            if clean_outcome == "REAPPROVE":
                if clean_expected_tok:
                    cur = self._conn.execute(
                        """
                        UPDATE mobile_actions
                        SET status = 'APPROVED',
                            attempt_no = attempt_no + 1,
                            approved_by = ?,
                            claimed_by_device_id = '',
                            claim_token = '',
                            claimed_at = '',
                            lease_expires_at = '',
                            error = ?,
                            updated_at = ?
                        WHERE action_id = ? AND status = 'RECONCILE_REQUIRED' AND claim_token = ?
                        """,
                        (clean_actor, safe_note, now, action_id, clean_expected_tok),
                    )
                else:
                    cur = self._conn.execute(
                        """
                        UPDATE mobile_actions
                        SET status = 'APPROVED',
                            attempt_no = attempt_no + 1,
                            approved_by = ?,
                            claimed_by_device_id = '',
                            claim_token = '',
                            claimed_at = '',
                            lease_expires_at = '',
                            error = ?,
                            updated_at = ?
                        WHERE action_id = ? AND status = 'RECONCILE_REQUIRED'
                        """,
                        (clean_actor, safe_note, now, action_id),
                    )
            else:
                if clean_expected_tok:
                    cur = self._conn.execute(
                        """
                        UPDATE mobile_actions
                        SET status = ?,
                            result_summary = CASE WHEN ? = 'EXECUTED' THEN ? ELSE result_summary END,
                            error = CASE WHEN ? = 'FAILED' THEN ? ELSE '' END,
                            updated_at = ?
                        WHERE action_id = ? AND status = 'RECONCILE_REQUIRED' AND claim_token = ?
                        """,
                        (
                            clean_outcome,
                            clean_outcome,
                            safe_note,
                            clean_outcome,
                            safe_note,
                            now,
                            action_id,
                            clean_expected_tok,
                        ),
                    )
                else:
                    cur = self._conn.execute(
                        """
                        UPDATE mobile_actions
                        SET status = ?,
                            result_summary = CASE WHEN ? = 'EXECUTED' THEN ? ELSE result_summary END,
                            error = CASE WHEN ? = 'FAILED' THEN ? ELSE '' END,
                            updated_at = ?
                        WHERE action_id = ? AND status = 'RECONCILE_REQUIRED'
                        """,
                        (clean_outcome, clean_outcome, safe_note, clean_outcome, safe_note, now, action_id),
                    )
            row = self._conn.execute(
                "SELECT * FROM mobile_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
            if cur.rowcount == 0:
                raise MobileConflictError(f"仅 RECONCILE_REQUIRED 状态可人工核对，当前为 {row['status']}")
            return self._row_to_action(row)
