# ruff: noqa: RUF001
"""Independent Periodic Verifier (drift detector) and Daily Operational/Security Digest.

Never trusts an LLM's self-reported completion claims: independently verifies
ProgressArtifact integrity, workspace file existence, outbox reconciliation, and
optional machine invariants. Any false completion claim produces `DRIFT_DETECTED`,
auto-pauses active/waiting missions, logs an immutable event, and alerts the operator.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from daedalus.domain.fsm import RunState
from daedalus.domain.ids import utc_now
from daedalus.harness.channels import (
    ChannelDispatcher,
    NotificationMessage,
    NotificationSeverity,
)
from daedalus.harness.contracts import OutboxStatus
from daedalus.harness.handoff import (
    HandoffDriftError,
    MissionManager,
    validate_progress_artifact,
)
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.infrastructure.store.event_store import EventStore

InvariantCheck = tuple[str, Callable[[], tuple[bool, str]]]

_FILE_CLAIM_QUOTED_RE = re.compile(r'file:["\']([^"\'\n]+)["\']')
_FILE_CLAIM_UNQUOTED_RE = re.compile(r"file:([^\s,，。；;：:)\]）】\"'`]+)")
_WRITTEN_TAG_RE = re.compile(r"\[已写入\]\s*([^\s,，。；;：:)\]）】\"'`]+(?:\s+[^\s,，。；;：:)\]）】\"'`]+)*\.[A-Za-z0-9]{1,8})")
_BACKTICK_PATH_RE = re.compile(
    r"`((?:drafts|sources|reports|notes|docs|output)/[^`\n]+?\.[A-Za-z0-9]{1,8})`"
)
_GENERATION_INTENT_RE = re.compile(
    r"(?:(?:生成|撰写|起草|输出|写入|保存|整理出一份|帮我写)(?:一份|一个|本周|今日|昨日|新的)?[^。！？\n]{0,16}"
    r"(?:周报|晨报|日报|简报|纪要|草稿|报告|文档|清单|方案|文件)|"
    r"\b(?:generate|write|save|draft|create)\s+(?:a\s+|the\s+)?(?:weekly\s+report|morning\s+brief|report|draft|file|document)\b)",
    re.IGNORECASE,
)


class DeliveryGrade(StrEnum):
    REPLIED = "REPLIED"
    EXECUTED = "EXECUTED"
    GENERATED = "GENERATED"
    VERIFIED = "VERIFIED"
    NEEDS_CONFIRMATION = "NEEDS_CONFIRMATION"
    PARTIAL = "PARTIAL"


DELIVERY_GRADE_LABELS: dict[str, str] = {
    DeliveryGrade.REPLIED.value: "已回复",
    DeliveryGrade.EXECUTED.value: "已执行",
    DeliveryGrade.GENERATED.value: "已生成",
    DeliveryGrade.VERIFIED.value: "已验证",
    DeliveryGrade.NEEDS_CONFIRMATION.value: "待确认",
    DeliveryGrade.PARTIAL.value: "部分完成",
}


def extract_claimed_file_paths(texts: Sequence[str]) -> list[str]:
    """Extract workspace-relative claimed file paths, supporting Chinese names and spaces."""
    found: list[str] = []

    def _add(raw: str) -> None:
        cleaned = str(raw or "").strip().strip("`'\"。，,；;：:）)]】")
        cleaned = cleaned.replace("\\", "/")
        if not cleaned or "://" in cleaned or cleaned.startswith("/"):
            return
        if cleaned not in found:
            found.append(cleaned)

    for text in texts:
        src = str(text or "")
        if not src:
            continue
        for m in _FILE_CLAIM_QUOTED_RE.findall(src):
            _add(m)
        scrubbed = _FILE_CLAIM_QUOTED_RE.sub(" ", src)
        for m in _FILE_CLAIM_UNQUOTED_RE.findall(scrubbed):
            _add(m)
        for m in _WRITTEN_TAG_RE.findall(src):
            _add(m)
        for m in _BACKTICK_PATH_RE.findall(src):
            _add(m)
    return found


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    DRIFT_DETECTED = "DRIFT_DETECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True, slots=True)
class DeliveryAssessment:
    mission_id: str
    session_id: str
    grade: DeliveryGrade
    grade_label: str
    verification_status: VerificationStatus
    verified_files: tuple[str, ...] = ()
    missing_files: tuple[str, ...] = ()
    weak_files: tuple[str, ...] = ()
    citation_count: int = 0
    conflict_markers: int = 0
    reasons: tuple[str, ...] = ()
    verified_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "session_id": self.session_id,
            "grade": self.grade.value,
            "grade_label": self.grade_label,
            "verification_status": self.verification_status.value,
            "verified_files": list(self.verified_files),
            "missing_files": list(self.missing_files),
            "weak_files": list(self.weak_files),
            "citation_count": self.citation_count,
            "conflict_markers": self.conflict_markers,
            "reasons": list(self.reasons),
            "verified_at": self.verified_at,
        }


@dataclass(frozen=True, slots=True)
class VerificationCheck:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class VerificationReport:
    mission_id: str
    session_id: str
    status: VerificationStatus
    checks: tuple[VerificationCheck, ...]
    drift_reasons: tuple[str, ...] = ()
    auto_paused: bool = False
    delivery_grade: str = ""
    verified_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "session_id": self.session_id,
            "status": self.status.value,
            "checks": [c.to_dict() for c in self.checks],
            "drift_reasons": list(self.drift_reasons),
            "auto_paused": self.auto_paused,
            "delivery_grade": self.delivery_grade,
            "delivery_grade_label": DELIVERY_GRADE_LABELS.get(self.delivery_grade, ""),
            "verified_at": self.verified_at,
        }


@dataclass(frozen=True, slots=True)
class DailyDigest:
    day: str
    missions_total: int
    missions_by_status: dict[str, int]
    sessions_today: int
    tokens_used_today: int
    approvals_pending: int
    approvals_rejected: int
    tainted_sessions: int
    triggers_fired_today: int
    triggers_blocked_today: int
    memory_bands: dict[str, int]
    kill_switch_active: bool
    rendered_summary: str
    generated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "day": self.day,
            "missions_total": self.missions_total,
            "missions_by_status": dict(self.missions_by_status),
            "sessions_today": self.sessions_today,
            "tokens_used_today": self.tokens_used_today,
            "approvals_pending": self.approvals_pending,
            "approvals_rejected": self.approvals_rejected,
            "tainted_sessions": self.tainted_sessions,
            "triggers_fired_today": self.triggers_fired_today,
            "triggers_blocked_today": self.triggers_blocked_today,
            "memory_bands": dict(self.memory_bands),
            "kill_switch_active": self.kill_switch_active,
            "rendered_summary": self.rendered_summary,
            "generated_at": self.generated_at,
        }


def _safe_workspace_file(root: Path, rel: str) -> tuple[bool, str]:
    clean = rel.strip().replace("\\", "/")
    if not clean or clean.startswith("/") or ".." in clean.split("/"):
        return False, f"unsafe claimed file path: {rel!r}"
    candidate = root / clean
    if candidate.is_symlink():
        return False, f"claimed file is a symlink: {rel!r}"
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root.resolve()):
        return False, f"claimed file escapes workspace: {rel!r}"
    if not resolved.is_file():
        return False, f"claimed file does not exist on disk: {clean}"
    size = resolved.stat().st_size
    if size == 0:
        return False, f"claimed file is empty (0 bytes): {clean}"
    if resolved.suffix.lower() in {".md", ".txt", ".json", ".yaml", ".yml", ".csv"}:
        try:
            text = resolved.read_text(encoding="utf-8", errors="replace").strip()
            if not text:
                return False, f"claimed file contains only whitespace: {clean}"
        except OSError:
            pass
    return True, f"exists ({size} bytes)"


def _inspect_text_deliverable(root: Path, rel: str) -> tuple[int, int]:
    """Return `(citation_count, conflict_marker_count)` for a verified text/markdown deliverable."""
    clean = rel.strip().replace("\\", "/")
    candidate = root / clean
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return 0, 0
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root.resolve()):
            return 0, 0
        if resolved.suffix.lower() not in {".md", ".txt"}:
            return 0, 0
        text = resolved.read_text(encoding="utf-8", errors="replace")[:200_000]
        citations = text.count("[来源:")
        conflicts = text.count("⚠️") + text.count("待确认")
        return citations, conflicts
    except OSError:
        return 0, 0


class PeriodicVerifier:
    """Independent machine verifier detecting false progress claims and generating daily digests."""

    def __init__(
        self,
        *,
        store: EventStore,
        missions: MissionManager,
        memory: PersonalMemoryStore | None = None,
        channels: ChannelDispatcher | None = None,
        kill_switch_probe: Callable[[], bool] | None = None,
    ) -> None:
        self.store = store
        self.missions = missions
        self.memory = memory
        self.channels = channels
        self._kill_switch_probe = kill_switch_probe

    def verify_mission(
        self,
        mission_id: str,
        *,
        expected_files: Sequence[str] = (),
        invariants: Sequence[InvariantCheck] = (),
        auto_pause_on_drift: bool = True,
        actor: str = "periodic_verifier",
    ) -> VerificationReport:
        """Independently check claimed progress against workspace files, blobs, and outbox."""
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            return VerificationReport(
                mission_id=mission_id,
                session_id="",
                status=VerificationStatus.INCONCLUSIVE,
                checks=(
                    VerificationCheck("mission_exists", False, f"unknown mission {mission_id}"),
                ),
                drift_reasons=(f"unknown mission {mission_id}",),
            )

        sessions = self.missions.list_sessions(mission_id)
        latest_session = sessions[-1] if sessions else None
        parent_session = sessions[-2] if len(sessions) >= 2 else None
        session_id = latest_session.session_id if latest_session is not None else ""

        checks: list[VerificationCheck] = []
        drift_reasons: list[str] = []

        # 1. Reload & validate ProgressArtifact blob integrity and monotonicity.
        artifact = None
        if latest_session is not None and latest_session.progress_blob_sha256:
            try:
                artifact = self.missions.load_progress(latest_session)
                prev_artifact = (
                    self.missions.load_progress(parent_session)
                    if parent_session is not None
                    else None
                )
                if artifact is None:
                    raise HandoffDriftError("progress blob resolved to empty payload")
                compaction_verified = False
                if prev_artifact is not None:
                    missing_completed = [
                        item
                        for item in prev_artifact.completed_items
                        if item not in set(artifact.completed_items)
                    ]
                    if missing_completed:
                        # Distinguish legitimate control-plane compaction from silent progress drop:
                        # items moved out of the 32KB working summary must exist in a trusted archive.
                        archived_completed: set[str] = set()
                        for arch_sha in self.missions.session_archive_blobs(
                            mission_id, latest_session.session_id
                        ):
                            try:
                                arch_payload = self.missions.blob_store.get_json(arch_sha)
                                if isinstance(arch_payload, dict):
                                    for item in arch_payload.get("completed_items") or ():
                                        archived_completed.add(str(item))
                            except (FileNotFoundError, ValueError, OSError):
                                continue
                        if all(item in archived_completed for item in missing_completed):
                            compaction_verified = True
                validate_progress_artifact(
                    artifact,
                    expected_mission_id=mission_id,
                    expected_session_id=latest_session.session_id,
                    expected_constraints_digest=mission.constraints.digest(),
                    previous=prev_artifact,
                    allow_completed_reset=compaction_verified,
                )
                checks.append(
                    VerificationCheck(
                        "progress_artifact_integrity",
                        True,
                        f"verified digest {artifact.digest()[:12]} "
                        f"({len(artifact.completed_items)} completed)",
                    )
                )
            except (HandoffDriftError, ValueError, OSError) as error:
                reason = f"progress artifact verification failed: {error}"
                checks.append(VerificationCheck("progress_artifact_integrity", False, reason))
                drift_reasons.append(reason)
        elif mission.status is RunState.COMPLETED:
            reason = "mission marked COMPLETED without a persisted ProgressArtifact"
            checks.append(VerificationCheck("progress_artifact_integrity", False, reason))
            drift_reasons.append(reason)
        else:
            checks.append(
                VerificationCheck("progress_artifact_integrity", True, "no artifact yet")
            )

        # 2. Verify claimed workspace files exist and are non-empty on disk (supports Chinese/spaces).
        claimed_paths: list[str] = list(expected_files)
        if artifact is not None:
            for match in extract_claimed_file_paths((*artifact.completed_items, *artifact.verified_facts)):
                if match not in claimed_paths:
                    claimed_paths.append(match)

        verified_file_count = 0
        if claimed_paths:
            if not mission.workspace_root:
                reason = "claimed workspace files cannot be verified without workspace_root"
                checks.append(VerificationCheck("workspace_files", False, reason))
                drift_reasons.append(reason)
            else:
                ws_root = Path(mission.workspace_root)
                for rel in claimed_paths:
                    ok, detail = _safe_workspace_file(ws_root, rel)
                    checks.append(VerificationCheck(f"file:{rel}", ok, detail))
                    if ok:
                        verified_file_count += 1
                    else:
                        drift_reasons.append(f"false completion claim: {detail}")
        else:
            checks.append(
                VerificationCheck(
                    "deliverable_evidence",
                    True,
                    "no file deliverables claimed (text/state check only)",
                )
            )

        # 3. Outbox reconciliation: no unresolved PENDING crash or REJECTED conflict on COMPLETED.
        outbox_rows = self.store.connection.execute(
            "SELECT outbox_id, tool_name, status FROM tool_outbox WHERE mission_id = ?",
            (mission_id,),
        ).fetchall()
        pending_conflicts = [
            f"{r['outbox_id']}({r['tool_name']})"
            for r in outbox_rows
            if str(r["status"]) == OutboxStatus.PENDING.value
        ]
        if pending_conflicts:
            reason = f"unresolved in-flight PENDING outbox intents: {', '.join(pending_conflicts)}"
            checks.append(VerificationCheck("outbox_reconciliation", False, reason))
            drift_reasons.append(reason)
        elif mission.status is RunState.COMPLETED:
            unsettled = [
                f"{r['outbox_id']}({r['status']})"
                for r in outbox_rows
                if str(r["status"]) == OutboxStatus.AWAITING_APPROVAL.value
            ]
            if unsettled:
                reason = f"mission COMPLETED while outbox still awaiting approval: {unsettled}"
                checks.append(VerificationCheck("outbox_reconciliation", False, reason))
                drift_reasons.append(reason)
            else:
                checks.append(VerificationCheck("outbox_reconciliation", True, "outbox consistent"))
        else:
            checks.append(VerificationCheck("outbox_reconciliation", True, "no pending conflict"))

        # 4. Run optional custom deterministic machine invariants.
        for inv_name, predicate in invariants:
            try:
                ok, detail = predicate()
            except Exception as error:  # noqa: BLE001
                ok, detail = False, f"invariant exception: {error}"
            checks.append(VerificationCheck(f"invariant:{inv_name}", bool(ok), str(detail)))
            if not ok:
                drift_reasons.append(f"invariant {inv_name} failed: {detail}")

        status = (
            VerificationStatus.DRIFT_DETECTED
            if drift_reasons
            else VerificationStatus.VERIFIED
        )

        auto_paused = False
        if (
            status is VerificationStatus.DRIFT_DETECTED
            and auto_pause_on_drift
            and mission.status in {RunState.RUNNING, RunState.WAITING_EVENT}
        ):
            self.missions.pause_mission(
                mission_id,
                actor=actor,
                reason=f"DRIFT_DETECTED: {'; '.join(drift_reasons[:2])}",
            )
            auto_paused = True

        if drift_reasons or mission.status in {
            RunState.PAUSED,
            RunState.AWAITING_APPROVAL,
            RunState.WAITING_EVENT,
            RunState.CANCELLED,
            RunState.FAILED,
        }:
            inferred_grade = DeliveryGrade.PARTIAL.value
        elif verified_file_count > 0:
            inferred_grade = DeliveryGrade.VERIFIED.value
        else:
            inferred_grade = DeliveryGrade.REPLIED.value

        report = VerificationReport(
            mission_id=mission_id,
            session_id=session_id,
            status=status,
            checks=tuple(checks),
            drift_reasons=tuple(drift_reasons),
            auto_paused=auto_paused,
            delivery_grade=inferred_grade,
        )
        with self.store.transaction():
            self.store.append_in_transaction(
                aggregate_id=f"mission:{mission_id}",
                execution_id=session_id or mission_id,
                event_type="MissionVerificationRecorded",
                actor=actor,
                payload=report.to_dict(),
            )

        if status is VerificationStatus.DRIFT_DETECTED and self.channels is not None:
            self.channels.notify(
                NotificationMessage(
                    severity=NotificationSeverity.ALERT,
                    title=f"Dots 独立校验发现进度漂移：{mission.title or mission_id}",
                    summary=f"状态标为 DRIFT_DETECTED：{'; '.join(drift_reasons[:2])}",
                    mission_id=mission_id,
                )
            )
        return report

    def evaluate_session_delivery(
        self,
        mission_id: str,
        *,
        session_id: str,
        session_status: RunState,
        answer: str = "",
        user_request: str = "",
        workspace_root: Path | None = None,
        expected_files: Sequence[str] = (),
        artifacts_written: Sequence[str] = (),
        tools_executed: int = 0,
        tools_succeeded: int = 0,
        pending_items: Sequence[str] = (),
        open_blockers: Sequence[str] = (),
        auto_pause_on_drift: bool = False,
        actor: str = "delivery_verifier",
    ) -> DeliveryAssessment:
        """Deterministic post-session grading distinguishing REPLIED / EXECUTED / GENERATED / VERIFIED / NEEDS_CONFIRMATION / PARTIAL."""
        mission = self.missions.get_mission(mission_id)
        ws_root = workspace_root
        if ws_root is None and mission is not None and mission.workspace_root:
            ws_root = Path(mission.workspace_root).expanduser().resolve()

        all_claimed: list[str] = []
        for raw in (*expected_files, *artifacts_written):
            clean = str(raw or "").strip().replace("\\", "/")
            if clean and clean not in all_claimed:
                all_claimed.append(clean)
        for extracted in extract_claimed_file_paths((answer,)):
            if extracted not in all_claimed:
                all_claimed.append(extracted)

        report = self.verify_mission(
            mission_id,
            expected_files=tuple(all_claimed),
            auto_pause_on_drift=auto_pause_on_drift,
            actor=actor,
        )

        verified_files: list[str] = []
        missing_files: list[str] = []
        weak_files: list[str] = []
        total_citations = 0
        total_conflicts = 0
        if all_claimed and ws_root is not None:
            for rel in all_claimed:
                ok, detail = _safe_workspace_file(ws_root, rel)
                if ok:
                    verified_files.append(rel)
                    c_n, w_n = _inspect_text_deliverable(ws_root, rel)
                    total_citations += c_n
                    total_conflicts += w_n
                elif "empty" in detail or "whitespace" in detail:
                    weak_files.append(rel)
                else:
                    missing_files.append(rel)
        elif all_claimed:
            missing_files.extend(all_claimed)

        reasons: list[str] = list(report.drift_reasons)
        has_gen_intent = bool(
            expected_files
            or _GENERATION_INTENT_RE.search(user_request or "")
            or (mission is not None and _GENERATION_INTENT_RE.search(mission.objective or ""))
        )

        if session_status in {
            RunState.PAUSED,
            RunState.AWAITING_APPROVAL,
            RunState.WAITING_EVENT,
            RunState.CANCELLED,
            RunState.FAILED,
        }:
            grade = DeliveryGrade.PARTIAL
            reasons.append(f"任务当前处于 {session_status.value} 状态，尚未完整交付")
        elif missing_files or weak_files or report.status is VerificationStatus.DRIFT_DETECTED:
            grade = DeliveryGrade.PARTIAL
            if missing_files:
                reasons.append(f"声明或预期产物不存在于磁盘：{', '.join(missing_files[:4])}")
            if weak_files:
                reasons.append(f"产物文件为空白：{', '.join(weak_files[:4])}")
        elif has_gen_intent and not verified_files:
            grade = DeliveryGrade.PARTIAL
            reasons.append("请求要求生成产物文件，但本轮未在工作区生成任何有效文件")
        elif pending_items or open_blockers:
            grade = DeliveryGrade.PARTIAL
            reasons.append("仍有未完成待办或阻塞项")
        elif verified_files:
            if total_conflicts > 0 or "⚠️" in (answer or ""):
                grade = DeliveryGrade.NEEDS_CONFIRMATION
                reasons.append(
                    f"产物已落盘（{len(verified_files)} 份），但包含 {max(1, total_conflicts)} 处冲突/待确认项"
                )
            elif expected_files or total_citations > 0:
                grade = DeliveryGrade.VERIFIED
            else:
                grade = DeliveryGrade.GENERATED
        elif tools_succeeded > 0:
            if "⚠️" in (answer or "") or "待确认" in (answer or ""):
                grade = DeliveryGrade.NEEDS_CONFIRMATION
            else:
                grade = DeliveryGrade.EXECUTED
        else:
            if "⚠️" in (answer or "") or "待确认" in (answer or ""):
                grade = DeliveryGrade.NEEDS_CONFIRMATION
            else:
                grade = DeliveryGrade.REPLIED

        eff_status = (
            VerificationStatus.DRIFT_DETECTED
            if (
                missing_files
                or weak_files
                or (has_gen_intent and not verified_files and session_status is RunState.COMPLETED)
            )
            else report.status
        )
        return DeliveryAssessment(
            mission_id=mission_id,
            session_id=session_id,
            grade=grade,
            grade_label=DELIVERY_GRADE_LABELS[grade.value],
            verification_status=eff_status,
            verified_files=tuple(verified_files),
            missing_files=tuple(missing_files),
            weak_files=tuple(weak_files),
            citation_count=total_citations,
            conflict_markers=total_conflicts,
            reasons=tuple(dict.fromkeys(reasons)),
        )

    def generate_daily_digest(self, *, day_iso: str = "", record_event: bool = True) -> DailyDigest:
        """Build a compact operational, token-budget, security, and memory summary for `day_iso`."""
        day = (day_iso or utc_now())[:10]
        conn = self.store.connection

        mission_rows = conn.execute(
            "SELECT status, tokens_used_today, budget_day FROM missions"
        ).fetchall()
        by_status: dict[str, int] = {}
        tokens_today = 0
        for row in mission_rows:
            st = str(row["status"])
            by_status[st] = by_status.get(st, 0) + 1
            if str(row["budget_day"]) == day:
                tokens_today += int(row["tokens_used_today"] or 0)

        sessions_today = int(
            conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE started_at LIKE ?",
                (f"{day}%",),
            ).fetchone()[0]
        )
        tainted_sessions = int(
            conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE tainted = 1 AND started_at LIKE ?",
                (f"{day}%",),
            ).fetchone()[0]
        )
        approvals_pending = int(
            conn.execute(
                "SELECT COUNT(*) FROM tool_outbox WHERE status = ?",
                (OutboxStatus.AWAITING_APPROVAL.value,),
            ).fetchone()[0]
        )
        approvals_rejected = int(
            conn.execute(
                "SELECT COUNT(*) FROM tool_outbox WHERE status = ? AND updated_at LIKE ?",
                (OutboxStatus.REJECTED.value, f"{day}%"),
            ).fetchone()[0]
        )
        triggers_fired = int(
            conn.execute(
                "SELECT COUNT(*) FROM events "
                "WHERE event_type = 'TriggerFired' AND timestamp LIKE ?",
                (f"{day}%",),
            ).fetchone()[0]
        )
        triggers_blocked = int(
            conn.execute(
                "SELECT COUNT(*) FROM events "
                "WHERE event_type = 'TriggerBlocked' AND timestamp LIKE ?",
                (f"{day}%",),
            ).fetchone()[0]
        )

        memory_bands = {"hot": 0, "warm": 0, "cold": 0, "forgetting_candidates": 0}
        if self.memory is not None:
            now_utc = utc_now()
            eval_now = now_utc if day == now_utc[:10] else f"{day}T23:59:59Z"
            stats = self.memory.evaluate_temperatures(now_iso=eval_now, persist=False)
            memory_bands = {
                "hot": int(stats["hot"]),
                "warm": int(stats["warm"]),
                "cold": int(stats["cold"]),
                "forgetting_candidates": int(stats["forgetting_candidates"]),
            }

        ks_active = bool(self._kill_switch_probe()) if self._kill_switch_probe else False
        mem_hot = memory_bands["hot"]
        mem_warm = memory_bands["warm"]
        mem_cold = memory_bands["cold"]
        rendered = (
            f"Dots 每日摘要 ({day}) · 任务 {len(mission_rows)}（待批 {approvals_pending}）"
            f" · 会话 {sessions_today}（染毒 {tainted_sessions}）"
            f" · 今日 Token {tokens_today} · 触发 {triggers_fired}/拦 {triggers_blocked}"
            f" · 记忆 HOT={mem_hot}/WARM={mem_warm}/COLD={mem_cold}"
            f" · 急停={'ON' if ks_active else 'OFF'}"
        )
        digest = DailyDigest(
            day=day,
            missions_total=len(mission_rows),
            missions_by_status=by_status,
            sessions_today=sessions_today,
            tokens_used_today=tokens_today,
            approvals_pending=approvals_pending,
            approvals_rejected=approvals_rejected,
            tainted_sessions=tainted_sessions,
            triggers_fired_today=triggers_fired,
            triggers_blocked_today=triggers_blocked,
            memory_bands=memory_bands,
            kill_switch_active=ks_active,
            rendered_summary=rendered,
        )
        if record_event:
            with self.store.transaction():
                self.store.append_in_transaction(
                    aggregate_id=f"digest:{day}",
                    execution_id=f"digest:{day}",
                    event_type="DailyDigestGenerated",
                    actor="periodic_verifier",
                    payload=digest.to_dict(),
                )
        return digest

    def push_daily_digest(self, *, day_iso: str = "") -> DailyDigest:
        digest = self.generate_daily_digest(day_iso=day_iso, record_event=True)
        if self.channels is not None:
            self.channels.notify(
                NotificationMessage(
                    severity=NotificationSeverity.INFO,
                    title=f"Dots 每日运行与安全摘要（{digest.day}）",
                    summary=digest.rendered_summary,
                )
            )
        return digest
