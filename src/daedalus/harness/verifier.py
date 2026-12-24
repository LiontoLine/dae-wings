"""Independent Periodic Verifier (drift detector) and Daily Operational/Security Digest.

Never trusts an LLM's self-reported completion claims: independently verifies
ProgressArtifact integrity, workspace file existence, outbox reconciliation, and
optional machine invariants. Any false completion claim produces `DRIFT_DETECTED`,
auto-pauses active/waiting missions, logs an immutable event, and alerts the operator.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from daedalus.domain.fsm import RunState
from daedalus.domain.ids import utc_now
from daedalus.domain.pathglob import matches_any, normalize_path
from daedalus.harness.channels import (
    ChannelDispatcher,
    NotificationMessage,
    NotificationSeverity,
)
from daedalus.harness.contracts import OutboxStatus
from daedalus.harness.evidence import ExportDraft, audit_draft_evidence
from daedalus.harness.handoff import (
    HandoffDriftError,
    MissionManager,
    validate_progress_artifact,
)
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.security.boundary import ALWAYS_DENIED_PATHS

InvariantCheck = tuple[str, Callable[[], tuple[bool, str]]]

_FILE_CLAIM_QUOTED_RE = re.compile(r'file:["\']([^"\'\n]+)["\']')
_FILE_CLAIM_UNQUOTED_RE = re.compile(r"file:([^\s,，。；;：:)\]）】\"'`]+)")
_WRITTEN_TAG_RE = re.compile(r"\[已写入\]\s*([^\s,，。；;：:)\]）】\"'`]+(?:\s+[^\s,，。；;：:)\]）】\"'`]+)*\.[A-Za-z0-9]{1,8})")
_BACKTICK_PATH_RE = re.compile(r"`((?:drafts|sources|reports|notes|docs|output)/[^`\n]+?\.[A-Za-z0-9]{1,8})`")
_PLAIN_PATH_RE = re.compile(
    r"(?:^|[\s，,。；;：:(（\[【见在到为于])((?:drafts|sources|reports|notes|docs|output)/[^\s`'\"）)\]】。，,；;：:]+?\.[A-Za-z0-9]{1,8})"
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
        for m in _PLAIN_PATH_RE.findall(scrubbed):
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
    stale_unwritten_files: tuple[str, ...] = ()
    citation_count: int = 0
    valid_citations: int = 0
    broken_citations: int = 0
    stale_citations: int = 0
    missing_heading_citations: int = 0
    uncited_claims: int = 0
    conflict_markers: int = 0
    checked_sources: tuple[str, ...] = ()
    failed_sources: tuple[str, ...] = ()
    required_missing_sources: tuple[str, ...] = ()
    truncated_sources: tuple[str, ...] = ()
    detected_anomalies: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    template_id: str = ""
    tools_succeeded: int = 0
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
            "stale_unwritten_files": list(self.stale_unwritten_files),
            "citation_count": self.citation_count,
            "valid_citations": self.valid_citations,
            "broken_citations": self.broken_citations,
            "stale_citations": self.stale_citations,
            "missing_heading_citations": self.missing_heading_citations,
            "uncited_claims": self.uncited_claims,
            "conflict_markers": self.conflict_markers,
            "checked_sources": list(self.checked_sources),
            "failed_sources": list(self.failed_sources),
            "required_missing_sources": list(self.required_missing_sources),
            "truncated_sources": list(self.truncated_sources),
            "detected_anomalies": list(self.detected_anomalies),
            "reasons": list(self.reasons),
            "template_id": self.template_id,
            "tools_succeeded": self.tools_succeeded,
            "verified_at": self.verified_at,
        }


def classify_delivery_grade(
    *,
    session_status: RunState,
    drift_reasons: Sequence[str] = (),
    missing_files: Sequence[str] = (),
    weak_files: Sequence[str] = (),
    stale_unwritten_files: Sequence[str] = (),
    has_gen_intent: bool = False,
    verified_files: Sequence[str] = (),
    pending_items: Sequence[str] = (),
    open_blockers: Sequence[str] = (),
    template_id: str = "",
    checked_sources: Sequence[str] = (),
    failed_sources: Sequence[str] = (),
    required_missing_sources: Sequence[str] = (),
    truncated_sources: Sequence[str] = (),
    detected_anomalies: Sequence[str] = (),
    tools_succeeded: int = 0,
    total_valid_cites: int = 0,
    total_broken_cites: int = 0,
    total_stale_cites: int = 0,
    total_missing_heading_cites: int = 0,
    total_uncited_claims: int = 0,
    total_conflicts: int = 0,
    answer: str = "",
    extra_confirmation_gaps: bool = False,
    base_status: VerificationStatus = VerificationStatus.VERIFIED,
) -> tuple[DeliveryGrade, VerificationStatus, tuple[str, ...]]:
    """Single pure delivery-grade & verification-status classifier shared by auto and manual verification."""
    reasons: list[str] = []
    clean_checked = tuple(str(x).strip() for x in checked_sources if str(x).strip())
    clean_missing_src = tuple(str(x).strip() for x in required_missing_sources if str(x).strip())
    clean_failed_src = tuple(str(x).strip() for x in failed_sources if str(x).strip())
    clean_truncated_src = tuple(str(x).strip() for x in truncated_sources if str(x).strip())
    clean_anomalies = tuple(str(x).strip() for x in detected_anomalies if str(x).strip())

    has_truth_drift = bool(
        drift_reasons
        or missing_files
        or weak_files
        or stale_unwritten_files
        or total_broken_cites > 0
        or base_status is VerificationStatus.DRIFT_DETECTED
        or (has_gen_intent and not verified_files and session_status is RunState.COMPLETED)
        or (template_id == "hourly_patrol" and not clean_checked and tools_succeeded == 0)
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
    elif has_truth_drift:
        grade = DeliveryGrade.PARTIAL
        if missing_files:
            reasons.append(f"声明或预期产物不存在于磁盘：{', '.join(missing_files[:4])}")
        if weak_files:
            reasons.append(f"产物文件为空白：{', '.join(weak_files[:4])}")
        if stale_unwritten_files:
            reasons.append(f"目标文件存在旧版本但本轮未执行写入，拒绝冒充新交付：{', '.join(stale_unwritten_files[:4])}")
        if has_gen_intent and not verified_files and session_status is RunState.COMPLETED:
            reasons.append("请求要求生成产物文件，但本轮未执行真实写入")
        if template_id == "hourly_patrol" and not clean_checked and tools_succeeded == 0:
            reasons.append("巡检任务未完成任何数据源或工具检查，不能报告正常")
    elif pending_items or open_blockers:
        grade = DeliveryGrade.PARTIAL
        reasons.append("仍有未完成待办或阻塞项")
    elif template_id == "hourly_patrol":
        if clean_failed_src:
            grade = DeliveryGrade.PARTIAL
            reasons.append(f"巡检数据源查询失败，无法确认正常：{'；'.join(clean_failed_src[:3])}")
        elif clean_missing_src:
            grade = DeliveryGrade.PARTIAL
            reasons.append(f"巡检必要数据源不可用，无法确认正常：{'；'.join(clean_missing_src[:3])}")
        elif clean_anomalies:
            grade = DeliveryGrade.NEEDS_CONFIRMATION
            reasons.append(f"巡检检出 {len(clean_anomalies)} 项待关注异常：{'；'.join(clean_anomalies[:3])}")
        elif clean_truncated_src or extra_confirmation_gaps:
            grade = DeliveryGrade.NEEDS_CONFIRMATION
            if clean_truncated_src:
                reasons.append(f"巡检仅扫描部分范围（数据已截断），未能确认全量正常：{'；'.join(clean_truncated_src[:3])}")
        else:
            grade = DeliveryGrade.VERIFIED
            reasons.append(f"已完成 {len(clean_checked)} 项巡检核查，未发现异常")
    elif verified_files:
        if (
            clean_failed_src
            or clean_missing_src
            or clean_truncated_src
            or total_stale_cites > 0
            or total_missing_heading_cites > 0
            or total_conflicts > 0
            or total_uncited_claims > 0
            or extra_confirmation_gaps
            or "⚠️" in (answer or "")
        ):
            grade = DeliveryGrade.NEEDS_CONFIRMATION
            if clean_failed_src:
                reasons.append(f"数据采集存在查询失败：{'；'.join(clean_failed_src[:3])}")
            if clean_missing_src:
                reasons.append(f"必要数据源不可用或缺失：{'；'.join(clean_missing_src[:3])}")
            if clean_truncated_src:
                reasons.append(f"数据采集存在范围截断，无法确认全量完整：{'；'.join(clean_truncated_src[:3])}")
        elif total_valid_cites > 0:
            grade = DeliveryGrade.VERIFIED
        else:
            grade = DeliveryGrade.GENERATED
    elif tools_succeeded > 0:
        if (
            clean_failed_src
            or clean_missing_src
            or clean_truncated_src
            or clean_anomalies
            or extra_confirmation_gaps
            or "⚠️" in (answer or "")
            or "待确认" in (answer or "")
        ):
            grade = DeliveryGrade.NEEDS_CONFIRMATION
            if clean_failed_src:
                reasons.append(f"数据采集存在查询失败：{'；'.join(clean_failed_src[:3])}")
            if clean_missing_src:
                reasons.append(f"必要数据源不可用或缺失：{'；'.join(clean_missing_src[:3])}")
            if clean_truncated_src:
                reasons.append(f"数据采集存在范围截断：{'；'.join(clean_truncated_src[:3])}")
            if clean_anomalies:
                reasons.append(f"检出 {len(clean_anomalies)} 项待关注异常：{'；'.join(clean_anomalies[:3])}")
        else:
            grade = DeliveryGrade.EXECUTED
    else:
        if (
            clean_failed_src
            or clean_missing_src
            or clean_truncated_src
            or clean_anomalies
            or extra_confirmation_gaps
            or "⚠️" in (answer or "")
            or "待确认" in (answer or "")
        ):
            grade = DeliveryGrade.NEEDS_CONFIRMATION
            if clean_failed_src:
                reasons.append(f"数据采集存在查询失败：{'；'.join(clean_failed_src[:3])}")
            if clean_missing_src:
                reasons.append(f"必要数据源不可用或缺失：{'；'.join(clean_missing_src[:3])}")
            if clean_truncated_src:
                reasons.append(f"数据采集存在范围截断：{'；'.join(clean_truncated_src[:3])}")
            if clean_anomalies:
                reasons.append(f"检出 {len(clean_anomalies)} 项待关注异常：{'；'.join(clean_anomalies[:3])}")
        else:
            grade = DeliveryGrade.REPLIED

    has_inconclusive = bool(
        clean_failed_src or clean_missing_src or clean_truncated_src or extra_confirmation_gaps or base_status is VerificationStatus.INCONCLUSIVE
    )
    if has_truth_drift:
        eff_status = VerificationStatus.DRIFT_DETECTED
    elif has_inconclusive or (grade is DeliveryGrade.NEEDS_CONFIRMATION and bool(clean_anomalies and template_id == "hourly_patrol")):
        eff_status = VerificationStatus.INCONCLUSIVE
    else:
        eff_status = base_status

    return grade, eff_status, tuple(dict.fromkeys(reasons))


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


_MAX_AUDIT_READ_BYTES = 200_000


def _read_bounded_text(resolved: Path) -> str:
    with open(resolved, "rb") as fh:
        raw = fh.read(_MAX_AUDIT_READ_BYTES)
    return raw.decode("utf-8", errors="replace")


def _resolve_verified_deliverable(root: Path, rel: str) -> tuple[Path | None, str, str]:
    """Validate path policy, ancestor symlinks, regular-file status, and hardlinks before reading."""
    clean = rel.strip().replace("\\", "/")
    if not clean or "\x00" in clean or clean.startswith(("/", "~")) or ".." in clean.split("/"):
        return None, "", f"unsafe claimed file path: {rel!r}"
    norm_in = normalize_path(clean)
    if not norm_in or matches_any(ALWAYS_DENIED_PATHS, norm_in, case_sensitive=False):
        return None, "", f"claimed file path denied by platform policy: {rel!r}"
    root_abs = root.resolve()
    parts = norm_in.split("/")
    strict_symlink = parts[0].casefold() == "sources"
    cur = root_abs
    for idx, part in enumerate(parts):
        cur = cur / part
        is_leaf = idx == len(parts) - 1
        if (strict_symlink or is_leaf) and cur.is_symlink():
            return None, "", f"claimed file traverses a forbidden symlink: {rel!r}"
    resolved = cur.resolve()
    if not resolved.is_relative_to(root_abs):
        return None, "", f"claimed file escapes workspace: {rel!r}"
    norm_rel = normalize_path(resolved.relative_to(root_abs).as_posix())
    if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel, case_sensitive=False):
        return None, "", f"resolved file path denied by platform policy: {norm_rel or rel!r}"
    try:
        st = resolved.lstat()
    except OSError:
        return None, norm_rel, f"claimed file does not exist on disk: {clean}"
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return None, norm_rel, f"claimed file is not a regular unlinked file: {clean}"
    return resolved, norm_rel, ""


def _safe_workspace_file(root: Path, rel: str) -> tuple[bool, str]:
    resolved, clean, err = _resolve_verified_deliverable(root, rel)
    if resolved is None:
        return False, err
    size = resolved.stat().st_size
    if size == 0:
        return False, f"claimed file is empty (0 bytes): {clean}"
    if resolved.suffix.lower() in {".md", ".txt", ".json", ".yaml", ".yml", ".csv"}:
        try:
            if not _read_bounded_text(resolved).strip():
                return False, f"claimed file contains only whitespace: {clean}"
        except OSError:
            pass
    return True, f"exists ({size} bytes)"


def _inspect_deliverable_once(root: Path, rel: str) -> tuple[str, str, dict[str, Any] | None]:
    """Single bounded read combining boundary check, non-empty check, and `evidence.audit_draft_evidence`.

    Returns `(status, detail, evidence_audit)` where `status` is `'ok' | 'weak' | 'missing'`.
    """
    resolved, clean, err = _resolve_verified_deliverable(root, rel)
    if resolved is None:
        return "missing", err, None
    size = resolved.stat().st_size
    if size == 0:
        return "weak", f"claimed file is empty (0 bytes): {clean}", None

    suffix = resolved.suffix.lower()
    if suffix in {".md", ".txt", ".json", ".yaml", ".yml", ".csv"}:
        try:
            text = _read_bounded_text(resolved)
        except OSError as read_err:
            return "missing", f"unable to read file {clean}: {read_err}", None
        if not text.strip():
            return "weak", f"claimed file contains only whitespace: {clean}", None
        if suffix in {".md", ".txt"}:
            audit = dict(audit_draft_evidence(root, clean, text))
            already_flagged_lines = {
                int(it.get("line") or 0) for it in (*(audit.get("conflicts") or ()), *(audit.get("unresolved_items") or ())) if isinstance(it, dict)
            }
            extra_warnings = 0
            for idx, ln in enumerate(text.splitlines(), start=1):
                if idx in already_flagged_lines:
                    continue
                if any(tok in ln for tok in ("⚠️", "待确认", "TBD", "TODO:")):
                    extra_warnings += 1
            audit["extra_warning_markers"] = extra_warnings
            return "ok", f"exists ({size} bytes)", audit
    return "ok", f"exists ({size} bytes)", None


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

    def _latest_session_delivery_event(self, mission_id: str, session_id: str) -> dict[str, Any] | None:
        if not session_id:
            return None
        row = self.store.connection.execute(
            """
            SELECT payload
            FROM events
            WHERE aggregate_id = ?
              AND event_type = 'DotsTimelineEvent'
              AND payload LIKE '%"delivery_verified"%'
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (f"dots_timeline:{mission_id}",),
        ).fetchone()
        if row is None:
            return None
        try:
            env = json.loads(str(row["payload"] or "{}"))
            data = env.get("data") if isinstance(env, dict) and env.get("stream_event_type") == "delivery_verified" else None
            if isinstance(data, dict) and str(data.get("session_id") or "") == session_id:
                return data
        except json.JSONDecodeError:
            return None
        return None

    def verify_mission(
        self,
        mission_id: str,
        *,
        expected_files: Sequence[str] = (),
        invariants: Sequence[InvariantCheck] = (),
        auto_pause_on_drift: bool = True,
        actor: str = "periodic_verifier",
        _skip_file_checks: bool = False,
    ) -> VerificationReport:
        """Independently check claimed progress, deliverable citations, blobs, and outbox."""
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            return VerificationReport(
                mission_id=mission_id,
                session_id="",
                status=VerificationStatus.INCONCLUSIVE,
                checks=(VerificationCheck("mission_exists", False, f"unknown mission {mission_id}"),),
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
                prev_artifact = self.missions.load_progress(parent_session) if parent_session is not None else None
                if artifact is None:
                    raise HandoffDriftError("progress blob resolved to empty payload")
                compaction_verified = False
                if prev_artifact is not None:
                    missing_completed = [item for item in prev_artifact.completed_items if item not in set(artifact.completed_items)]
                    if missing_completed:
                        # Distinguish legitimate control-plane compaction from silent progress drop:
                        # items moved out of the 32KB working summary must exist in a trusted archive.
                        archived_completed: set[str] = set()
                        for arch_sha in self.missions.session_archive_blobs(mission_id, latest_session.session_id):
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
                        f"verified digest {artifact.digest()[:12]} ({len(artifact.completed_items)} completed)",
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
            checks.append(VerificationCheck("progress_artifact_integrity", True, "no artifact yet"))

        # 2. Verify claimed workspace files & citations using the SAME single-read audit as automatic delivery.
        claimed_paths: list[str] = list(expected_files)
        if artifact is not None:
            for match in extract_claimed_file_paths((*artifact.completed_items, *artifact.verified_facts)):
                if match.startswith("sources/"):
                    continue
                if match not in claimed_paths:
                    claimed_paths.append(match)

        verified_file_paths: list[str] = []
        total_valid_cites = 0
        total_stale_cites = 0
        total_missing_heading_cites = 0
        total_uncited_claims = 0
        total_conflicts = 0
        prior_checked_src: list[str] = []
        prior_failed_src: list[str] = []
        prior_missing_src: list[str] = []
        prior_trunc_src: list[str] = []
        prior_anomalies: list[str] = []
        prior_template_id = ""
        prior_tools_succeeded = 0
        prior_stale_unwritten: list[str] = []
        has_confirmation_gaps = False
        if not _skip_file_checks:
            prior_delivery = self._latest_session_delivery_event(mission_id, session_id)
            if prior_delivery is not None:
                prior_template_id = str(prior_delivery.get("template_id") or "").strip()
                prior_tools_succeeded = int(prior_delivery.get("tools_succeeded") or 0)
                for p_rel in prior_delivery.get("verified_files") or ():
                    p_str = str(p_rel or "").strip()
                    if p_str and p_str not in claimed_paths:
                        claimed_paths.append(p_str)
                prior_stale_unwritten = [str(p).strip() for p in (prior_delivery.get("stale_unwritten_files") or ()) if str(p).strip()]
                if prior_stale_unwritten:
                    reason = f"latest session did not write claimed deliverables on disk: {', '.join(prior_stale_unwritten[:4])}"
                    checks.append(VerificationCheck("turn_write_binding", False, reason))
                    drift_reasons.append(reason)
                prior_checked_src = [str(x).strip() for x in (prior_delivery.get("checked_sources") or ()) if str(x).strip()]
                prior_failed_src = [str(x).strip() for x in (prior_delivery.get("failed_sources") or ()) if str(x).strip()]
                prior_missing_src = [str(x).strip() for x in (prior_delivery.get("required_missing_sources") or ()) if str(x).strip()]
                prior_trunc_src = [str(x).strip() for x in (prior_delivery.get("truncated_sources") or ()) if str(x).strip()]
                prior_anomalies = [str(x).strip() for x in (prior_delivery.get("detected_anomalies") or ()) if str(x).strip()]
                if prior_failed_src or prior_missing_src or prior_trunc_src:
                    has_confirmation_gaps = True
                    gap_details: list[str] = []
                    if prior_failed_src:
                        gap_details.append(f"failed={', '.join(prior_failed_src[:3])}")
                    if prior_missing_src:
                        gap_details.append(f"missing_required={', '.join(prior_missing_src[:3])}")
                    if prior_trunc_src:
                        gap_details.append(f"truncated={', '.join(prior_trunc_src[:3])}")
                    checks.append(
                        VerificationCheck(
                            "proactive_source_health",
                            False,
                            f"source completeness gaps in latest session ({'; '.join(gap_details)})",
                        )
                    )
            if claimed_paths:
                if not mission.workspace_root:
                    reason = "claimed workspace files cannot be verified without workspace_root"
                    checks.append(VerificationCheck("workspace_files", False, reason))
                    drift_reasons.append(reason)
                else:
                    ws_root = Path(mission.workspace_root)
                    for rel in claimed_paths:
                        status_flag, detail, audit = _inspect_deliverable_once(ws_root, rel)
                        ok = status_flag == "ok"
                        checks.append(VerificationCheck(f"file:{rel}", ok, detail))
                        if not ok:
                            drift_reasons.append(f"false completion claim: {detail}")
                            continue
                        verified_file_paths.append(rel)
                        if audit is not None and not rel.startswith("sources/"):
                            total_valid_cites += int(audit.get("cited_claims") or 0)
                            broken_n = len(audit.get("broken_citations") or ())
                            stale_n = len(audit.get("stale_citations") or ())
                            head_n = len(audit.get("missing_heading_citations") or ())
                            uncited_n = int(audit.get("uncited_claims_count") or 0)
                            conflict_n = (
                                len(audit.get("conflicts") or ())
                                + len(audit.get("unresolved_items") or ())
                                + int(audit.get("extra_warning_markers") or 0)
                            )
                            total_stale_cites += stale_n
                            total_missing_heading_cites += head_n
                            total_uncited_claims += uncited_n
                            total_conflicts += conflict_n
                            if broken_n:
                                bad_refs = [c.get("path", "") for c in (audit.get("broken_citations") or ())[:3]]
                                reason = f"broken citations in {rel}: {', '.join(bad_refs)}"
                                checks.append(VerificationCheck(f"evidence:{rel}", False, reason))
                                drift_reasons.append(reason)
                            elif stale_n or head_n or conflict_n or uncited_n:
                                has_confirmation_gaps = True
                                gap_parts: list[str] = []
                                if stale_n:
                                    gap_parts.append(f"{stale_n} stale")
                                if head_n:
                                    gap_parts.append(f"{head_n} missing_heading")
                                if conflict_n:
                                    gap_parts.append(f"{conflict_n} conflict/unresolved")
                                if uncited_n:
                                    gap_parts.append(f"{uncited_n} uncited")
                                checks.append(
                                    VerificationCheck(
                                        f"evidence:{rel}",
                                        False,
                                        f"evidence needs confirmation ({', '.join(gap_parts)})",
                                    )
                                )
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
        pending_conflicts = [f"{r['outbox_id']}({r['tool_name']})" for r in outbox_rows if str(r["status"]) == OutboxStatus.PENDING.value]
        if pending_conflicts:
            reason = f"unresolved in-flight PENDING outbox intents: {', '.join(pending_conflicts)}"
            checks.append(VerificationCheck("outbox_reconciliation", False, reason))
            drift_reasons.append(reason)
        elif mission.status is RunState.COMPLETED:
            unsettled = [f"{r['outbox_id']}({r['status']})" for r in outbox_rows if str(r["status"]) == OutboxStatus.AWAITING_APPROVAL.value]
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

        base_status = (
            VerificationStatus.DRIFT_DETECTED
            if drift_reasons
            else (VerificationStatus.INCONCLUSIVE if has_confirmation_gaps else VerificationStatus.VERIFIED)
        )
        if _skip_file_checks:
            grade_enum = DeliveryGrade.REPLIED
            status = base_status
        else:
            grade_enum, status, _ = classify_delivery_grade(
                session_status=mission.status,
                drift_reasons=drift_reasons,
                stale_unwritten_files=prior_stale_unwritten,
                verified_files=verified_file_paths,
                template_id=prior_template_id,
                checked_sources=prior_checked_src,
                failed_sources=prior_failed_src,
                required_missing_sources=prior_missing_src,
                truncated_sources=prior_trunc_src,
                detected_anomalies=prior_anomalies,
                tools_succeeded=prior_tools_succeeded,
                total_valid_cites=total_valid_cites,
                total_stale_cites=total_stale_cites,
                total_missing_heading_cites=total_missing_heading_cites,
                total_uncited_claims=total_uncited_claims,
                total_conflicts=total_conflicts,
                extra_confirmation_gaps=has_confirmation_gaps,
                base_status=base_status,
            )

        auto_paused = False
        if status is VerificationStatus.DRIFT_DETECTED and auto_pause_on_drift and mission.status in {RunState.RUNNING, RunState.WAITING_EVENT}:
            self.missions.pause_mission(
                mission_id,
                actor=actor,
                reason=f"DRIFT_DETECTED: {'; '.join(drift_reasons[:2])}",
            )
            auto_paused = True

        inferred_grade = grade_enum.value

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
        template_id: str = "",
        checked_sources: Sequence[str] = (),
        missing_sources: Sequence[str] = (),
        failed_sources: Sequence[str] = (),
        truncated_sources: Sequence[str] = (),
        detected_anomalies: Sequence[str] = (),
        auto_pause_on_drift: bool = False,
        actor: str = "delivery_verifier",
    ) -> DeliveryAssessment:
        """Deterministic post-session grading binding turn writes, real `evidence.audit_draft_evidence`, and patrol checks."""
        mission = self.missions.get_mission(mission_id)
        ws_root = workspace_root
        if ws_root is None and mission is not None and mission.workspace_root:
            ws_root = Path(mission.workspace_root).expanduser().resolve()

        written_norm: list[str] = []
        for raw in artifacts_written:
            clean = str(raw or "").strip().replace("\\", "/")
            if clean and clean not in written_norm:
                written_norm.append(clean)
        written_set = set(written_norm)

        expected_norm: list[str] = []
        for raw in expected_files:
            clean = str(raw or "").strip().replace("\\", "/")
            if clean and clean not in expected_norm:
                expected_norm.append(clean)

        if template_id == "hourly_patrol" and not expected_norm:
            has_gen_intent = False
        elif template_id:
            has_gen_intent = bool(expected_norm or (mission is not None and _GENERATION_INTENT_RE.search(mission.objective or "")))
        else:
            has_gen_intent = bool(
                expected_norm
                or _GENERATION_INTENT_RE.search(user_request or "")
                or (mission is not None and _GENERATION_INTENT_RE.search(mission.objective or ""))
            )
        require_fresh_write = has_gen_intent

        claimed_in_answer = extract_claimed_file_paths((answer,))
        requested_in_prompt = (
            [p for p in extract_claimed_file_paths((user_request,)) if not p.startswith("sources/")] if (has_gen_intent and not template_id) else []
        )
        all_claimed: list[str] = []
        for p in (*expected_norm, *written_norm, *claimed_in_answer, *requested_in_prompt):
            if p not in all_claimed:
                all_claimed.append(p)

        report = self.verify_mission(
            mission_id,
            expected_files=tuple(all_claimed),
            auto_pause_on_drift=auto_pause_on_drift,
            actor=actor,
            _skip_file_checks=True,
        )

        verified_files: list[str] = []
        missing_files: list[str] = []
        weak_files: list[str] = []
        stale_unwritten_files: list[str] = []

        total_citations = 0
        total_valid_cites = 0
        total_broken_cites = 0
        total_stale_cites = 0
        total_missing_heading_cites = 0
        total_uncited_claims = 0
        total_conflicts = 0
        evidence_reasons: list[str] = []

        if all_claimed and ws_root is not None:
            for rel in all_claimed:
                # Never treat pre-existing stale disk files as fresh delivery when generation was requested!
                # Note: read-only reference mentions under `sources/` are NOT deliverables unless expected.
                is_source_ref_only = rel.startswith("sources/") and rel not in expected_norm and rel not in written_set
                if is_source_ref_only:
                    continue
                status_flag, _detail, audit = _inspect_deliverable_once(ws_root, rel)
                if status_flag == "missing":
                    missing_files.append(rel)
                    continue
                if status_flag == "weak":
                    weak_files.append(rel)
                    continue
                if require_fresh_write and rel not in written_set:
                    stale_unwritten_files.append(rel)
                    continue
                verified_files.append(rel)
                if audit is not None:
                    total_citations += int(audit.get("citations_count") or 0)
                    total_valid_cites += int(audit.get("cited_claims") or 0)
                    broken_n = len(audit.get("broken_citations") or ())
                    stale_n = len(audit.get("stale_citations") or ())
                    head_n = len(audit.get("missing_heading_citations") or ())
                    uncited_n = int(audit.get("uncited_claims_count") or 0)
                    conflict_n = (
                        len(audit.get("conflicts") or ()) + len(audit.get("unresolved_items") or ()) + int(audit.get("extra_warning_markers") or 0)
                    )
                    total_broken_cites += broken_n
                    total_stale_cites += stale_n
                    total_missing_heading_cites += head_n
                    total_uncited_claims += uncited_n
                    total_conflicts += conflict_n
                    if broken_n:
                        bad_refs = [c.get("path", "") for c in (audit.get("broken_citations") or ())[:3]]
                        evidence_reasons.append(f"`{rel}` 存在无法解析的来源引用：{', '.join(bad_refs)}")
                    if stale_n:
                        evidence_reasons.append(f"`{rel}` 存在 {stale_n} 处过期版本引用（源文件已变更）")
                    if head_n:
                        evidence_reasons.append(f"`{rel}` 存在 {head_n} 处章节标题未命中引用")
                    if uncited_n:
                        evidence_reasons.append(f"`{rel}` 有 {uncited_n} 条事实陈述缺少有效来源")
                    if conflict_n:
                        evidence_reasons.append(f"`{rel}` 包含 {conflict_n} 处冲突或待确认事项")
        elif all_claimed:
            missing_files.extend(all_claimed)

        clean_checked = tuple(str(x).strip() for x in checked_sources if str(x).strip())
        clean_missing_src = tuple(str(x).strip() for x in missing_sources if str(x).strip())
        clean_failed_src = tuple(str(x).strip() for x in failed_sources if str(x).strip())
        clean_truncated_src = tuple(str(x).strip() for x in truncated_sources if str(x).strip())
        clean_anomalies = tuple(str(x).strip() for x in detected_anomalies if str(x).strip())

        grade, eff_status, classifier_reasons = classify_delivery_grade(
            session_status=session_status,
            drift_reasons=report.drift_reasons,
            missing_files=missing_files,
            weak_files=weak_files,
            stale_unwritten_files=stale_unwritten_files,
            has_gen_intent=has_gen_intent,
            verified_files=verified_files,
            pending_items=pending_items,
            open_blockers=open_blockers,
            template_id=template_id,
            checked_sources=clean_checked,
            failed_sources=clean_failed_src,
            required_missing_sources=clean_missing_src,
            truncated_sources=clean_truncated_src,
            detected_anomalies=clean_anomalies,
            tools_succeeded=tools_succeeded,
            total_valid_cites=total_valid_cites,
            total_broken_cites=total_broken_cites,
            total_stale_cites=total_stale_cites,
            total_missing_heading_cites=total_missing_heading_cites,
            total_uncited_claims=total_uncited_claims,
            total_conflicts=total_conflicts,
            answer=answer,
            base_status=report.status,
        )
        reasons: list[str] = list(report.drift_reasons) + evidence_reasons + list(classifier_reasons)

        return DeliveryAssessment(
            mission_id=mission_id,
            session_id=session_id,
            grade=grade,
            grade_label=DELIVERY_GRADE_LABELS[grade.value],
            verification_status=eff_status,
            verified_files=tuple(verified_files),
            missing_files=tuple(missing_files),
            weak_files=tuple(weak_files),
            stale_unwritten_files=tuple(stale_unwritten_files),
            citation_count=total_citations,
            valid_citations=total_valid_cites,
            broken_citations=total_broken_cites,
            stale_citations=total_stale_cites,
            missing_heading_citations=total_missing_heading_cites,
            uncited_claims=total_uncited_claims,
            conflict_markers=total_conflicts,
            checked_sources=clean_checked,
            failed_sources=clean_failed_src,
            required_missing_sources=clean_missing_src,
            truncated_sources=clean_truncated_src,
            detected_anomalies=clean_anomalies[:10],
            reasons=tuple(dict.fromkeys(reasons)),
            template_id=template_id,
            tools_succeeded=tools_succeeded,
        )

    def generate_daily_digest(self, *, day_iso: str = "", record_event: bool = True) -> DailyDigest:
        """Build a compact operational, token-budget, security, and memory summary for `day_iso`."""
        day = (day_iso or utc_now())[:10]
        conn = self.store.connection

        mission_rows = conn.execute("SELECT status, tokens_used_today, budget_day FROM missions").fetchall()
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
                "SELECT COUNT(*) FROM events WHERE event_type = 'TriggerFired' AND timestamp LIKE ?",
                (f"{day}%",),
            ).fetchone()[0]
        )
        triggers_blocked = int(
            conn.execute(
                "SELECT COUNT(*) FROM events WHERE event_type = 'TriggerBlocked' AND timestamp LIKE ?",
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

    def compute_truth_seal(
        self,
        mission_id: str,
        *,
        draft_path: str = "",
        expected_files: Sequence[str] = (),
        workspace_root: Path | None = None,
        export_draft: ExportDraft | None = None,
    ) -> dict[str, Any]:
        """Compute the deterministic C07 Truth Seal (`truth_seal`) for a mission and primary draft."""
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            return build_truth_seal(
                mission_id=mission_id,
                draft_path=draft_path,
                seal_grade=DeliveryGrade.PARTIAL,
                verification_status=VerificationStatus.INCONCLUSIVE,
                missing_files=tuple(expected_files),
            )

        ws_root = workspace_root
        if ws_root is None and mission.workspace_root:
            ws_root = Path(mission.workspace_root).expanduser().resolve()

        sessions = self.missions.list_sessions(mission_id)
        latest_session = sessions[-1] if sessions else None
        session_id = latest_session.session_id if latest_session is not None else ""
        tainted_context = bool(
            getattr(mission, "tainted", False)
            or (latest_session is not None and getattr(latest_session, "tainted", False))
        )

        # Fast-path immutable snapshot verification for export (zero TOCTOU second read).
        if export_draft is not None:
            audit = export_draft.audit
            total_citations = int(audit.get("citations_count") or 0)
            broken_n = int(audit.get("broken_citations_count", len(audit.get("broken_citations") or ())))
            stale_n = int(audit.get("stale_citations_count", len(audit.get("stale_citations") or ())))
            head_n = int(audit.get("missing_heading_count", len(audit.get("missing_heading_citations") or ())))
            valid_cites = int(
                audit.get("verified_citations", max(0, total_citations - broken_n - stale_n - head_n))
            )
            cited_claims = int(audit.get("cited_claims") or 0)
            total_checked_claims = int(audit.get("total_checked_claims") or 0)
            uncited_n = int(audit.get("uncited_claims_count") or 0)
            conflict_n = int(
                audit.get(
                    "conflict_count",
                    len(audit.get("conflicts") or ()) + len(audit.get("unresolved_items") or ()),
                )
            )
            file_hashes = {export_draft.path: export_draft.raw_sha256, **(audit.get("source_file_hashes") or {})}
            grade, eff_status, _ = classify_delivery_grade(
                session_status=mission.status if mission.status is not RunState.PENDING else RunState.COMPLETED,
                missing_files=[],
                weak_files=[],
                stale_unwritten_files=[],
                verified_files=[export_draft.path],
                tools_succeeded=1,
                total_valid_cites=valid_cites or cited_claims,
                total_broken_cites=broken_n,
                total_stale_cites=stale_n,
                total_missing_heading_cites=head_n,
                total_uncited_claims=uncited_n,
                total_conflicts=conflict_n,
            )
            return build_truth_seal(
                mission_id=mission_id,
                draft_path=export_draft.path,
                seal_grade=grade,
                verification_status=eff_status,
                cited_claims=cited_claims,
                total_checked_claims=total_checked_claims,
                verified_citations=valid_cites,
                total_citations=total_citations,
                broken_citations_count=broken_n,
                stale_citations_count=stale_n,
                missing_heading_count=head_n,
                uncited_claims_count=uncited_n,
                conflict_count=conflict_n,
                tainted_context=tainted_context,
                verified_files=(export_draft.path,),
                verified_file_hashes=file_hashes,
            )

        prior_delivery = self._latest_session_delivery_event(mission_id, session_id)
        target_files: list[str] = []
        for p in expected_files:
            clean = str(p or "").strip().replace("\\", "/")
            if clean and clean not in target_files:
                target_files.append(clean)
        clean_draft = str(draft_path or "").strip().replace("\\", "/")
        if clean_draft and clean_draft not in target_files:
            target_files.insert(0, clean_draft)
        if prior_delivery is not None:
            for p in prior_delivery.get("verified_files") or ():
                ps = str(p or "").strip().replace("\\", "/")
                if ps and ps not in target_files:
                    target_files.append(ps)
            for p in prior_delivery.get("missing_files") or ():
                ps = str(p or "").strip().replace("\\", "/")
                if ps and ps not in target_files:
                    target_files.append(ps)

        # Fallback: discover newest draft in drafts/ when no explicit draft_path or prior delivery exists.
        if not target_files and ws_root is not None and (ws_root / "drafts").is_dir():
            draft_files = sorted(
                (p for p in (ws_root / "drafts").rglob("*") if p.is_file() and not p.is_symlink() and not p.name.startswith(".")),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if draft_files:
                target_files.append(draft_files[0].relative_to(ws_root).as_posix())

        verified_files: list[str] = []
        missing_files: list[str] = []
        weak_files: list[str] = []
        stale_unwritten_files: list[str] = (
            [str(p).strip() for p in (prior_delivery.get("stale_unwritten_files") or ()) if str(p).strip()]
            if prior_delivery is not None
            else []
        )
        file_hashes: dict[str, str] = {}

        total_citations = 0
        verified_citations = 0
        cited_claims = 0
        total_checked_claims = 0
        broken_citations_count = 0
        stale_citations_count = 0
        missing_heading_count = 0
        uncited_claims_count = 0
        conflict_count = 0

        if target_files and ws_root is not None:
            for rel in target_files:
                status_flag, _detail, audit = _inspect_deliverable_once(ws_root, rel)
                if status_flag == "missing":
                    missing_files.append(rel)
                    continue
                if status_flag == "weak":
                    weak_files.append(rel)
                    continue
                verified_files.append(rel)
                try:
                    file_hashes[rel] = hashlib.sha256((ws_root / rel).read_bytes()).hexdigest()
                except OSError:
                    file_hashes[rel] = ""
                if audit is not None and not rel.startswith("sources/"):
                    total_citations += int(audit.get("citations_count") or 0)
                    broken_n = int(audit.get("broken_citations_count", len(audit.get("broken_citations") or ())))
                    stale_n = int(audit.get("stale_citations_count", len(audit.get("stale_citations") or ())))
                    head_n = int(audit.get("missing_heading_count", len(audit.get("missing_heading_citations") or ())))
                    valid_cites_file = int(
                        audit.get(
                            "verified_citations",
                            max(0, int(audit.get("citations_count") or 0) - broken_n - stale_n - head_n),
                        )
                    )
                    verified_citations += valid_cites_file
                    cited_claims += int(audit.get("cited_claims") or 0)
                    total_checked_claims += int(audit.get("total_checked_claims") or 0)
                    broken_citations_count += broken_n
                    stale_citations_count += stale_n
                    missing_heading_count += head_n
                    uncited_claims_count += int(audit.get("uncited_claims_count") or 0)
                    base_conflicts = int(
                        audit.get(
                            "conflict_count",
                            len(audit.get("conflicts") or ()) + len(audit.get("unresolved_items") or ()),
                        )
                    )
                    conflict_count += base_conflicts + int(audit.get("extra_warning_markers") or 0)
        elif target_files:
            missing_files.extend(target_files)

        primary_draft = clean_draft or (verified_files[0] if verified_files else (target_files[0] if target_files else ""))
        tools_succeeded = int((prior_delivery or {}).get("tools_succeeded") or 0)
        grade, eff_status, _ = classify_delivery_grade(
            session_status=mission.status if mission.status is not RunState.PENDING else RunState.COMPLETED,
            missing_files=missing_files,
            weak_files=weak_files,
            stale_unwritten_files=stale_unwritten_files,
            verified_files=verified_files,
            tools_succeeded=tools_succeeded,
            total_valid_cites=verified_citations or cited_claims,
            total_broken_cites=broken_citations_count,
            total_stale_cites=stale_citations_count,
            total_missing_heading_cites=missing_heading_count,
            total_uncited_claims=uncited_claims_count,
            total_conflicts=conflict_count,
        )

        return build_truth_seal(
            mission_id=mission_id,
            draft_path=primary_draft,
            seal_grade=grade,
            verification_status=eff_status,
            cited_claims=cited_claims,
            total_checked_claims=total_checked_claims,
            verified_citations=verified_citations,
            total_citations=total_citations,
            broken_citations_count=broken_citations_count,
            stale_citations_count=stale_citations_count,
            missing_heading_count=missing_heading_count,
            uncited_claims_count=uncited_claims_count,
            conflict_count=conflict_count,
            tainted_context=tainted_context,
            verified_files=tuple(verified_files),
            missing_files=tuple(missing_files),
            weak_files=tuple(weak_files),
            stale_unwritten_files=tuple(stale_unwritten_files),
            verified_file_hashes=file_hashes,
        )


def build_truth_seal(
    *,
    mission_id: str,
    draft_path: str = "",
    seal_grade: DeliveryGrade | str = DeliveryGrade.REPLIED,
    verification_status: VerificationStatus | str = VerificationStatus.VERIFIED,
    cited_claims: int = 0,
    total_checked_claims: int = 0,
    verified_citations: int = 0,
    total_citations: int = 0,
    broken_citations_count: int = 0,
    stale_citations_count: int = 0,
    missing_heading_count: int = 0,
    uncited_claims_count: int = 0,
    conflict_count: int = 0,
    tainted_context: bool = False,
    verified_files: Sequence[str] = (),
    missing_files: Sequence[str] = (),
    weak_files: Sequence[str] = (),
    stale_unwritten_files: Sequence[str] = (),
    verified_file_hashes: dict[str, str] | None = None,
    verified_at: str = "",
) -> dict[str, Any]:
    """Construct a deterministic C07 Truth Seal enforcing strict anti-bluff degradation invariants."""
    grade = seal_grade if isinstance(seal_grade, DeliveryGrade) else DeliveryGrade(str(seal_grade))
    v_status = (
        verification_status
        if isinstance(verification_status, VerificationStatus)
        else VerificationStatus(str(verification_status))
    )

    v_files = [str(f) for f in verified_files if str(f)]
    m_files = [str(f) for f in missing_files if str(f)]
    w_files = [str(f) for f in weak_files if str(f)]
    s_files = [str(f) for f in stale_unwritten_files if str(f)]

    # Hard Invariant 1: Any missing/weak/stale-unwritten file or broken citation ALWAYS downgrades to DRIFT_DETECTED + PARTIAL.
    if m_files or w_files or s_files or broken_citations_count > 0:
        v_status = VerificationStatus.DRIFT_DETECTED
        grade = DeliveryGrade.PARTIAL
    # Hard Invariant 2: Any stale/missing-heading/uncited/conflict issue caps seal_grade at NEEDS_CONFIRMATION.
    elif (
        stale_citations_count > 0
        or missing_heading_count > 0
        or uncited_claims_count > 0
        or conflict_count > 0
    ):
        if grade in {DeliveryGrade.VERIFIED, DeliveryGrade.GENERATED, DeliveryGrade.EXECUTED, DeliveryGrade.REPLIED}:
            grade = DeliveryGrade.NEEDS_CONFIRMATION
        if v_status is VerificationStatus.VERIFIED:
            v_status = VerificationStatus.INCONCLUSIVE

    if total_checked_claims > 0:
        coverage_ratio = round(min(1.0, max(0.0, cited_claims / total_checked_claims)), 4)
    elif total_citations > 0:
        coverage_ratio = round(min(1.0, max(0.0, verified_citations / total_citations)), 4)
    else:
        coverage_ratio = 0.0

    canonical_core = {
        "mission_id": str(mission_id),
        "draft_path": str(draft_path),
        "seal_grade": grade.value,
        "verification_status": v_status.value,
        "evidence_coverage_ratio": coverage_ratio,
        "cited_claims": int(cited_claims),
        "total_checked_claims": int(total_checked_claims),
        "verified_citations": int(verified_citations),
        "total_citations": int(total_citations),
        "broken_citations_count": int(broken_citations_count),
        "stale_citations_count": int(stale_citations_count),
        "missing_heading_count": int(missing_heading_count),
        "uncited_claims_count": int(uncited_claims_count),
        "conflict_count": int(conflict_count),
        "tainted_context": bool(tainted_context),
        "verified_files": v_files,
        "missing_files": m_files,
        "stale_unwritten_files": s_files,
        "verified_file_hashes": {k: str(v) for k, v in sorted((verified_file_hashes or {}).items())},
    }
    seal_digest = hashlib.sha256(
        json.dumps(canonical_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "mission_id": str(mission_id),
        "draft_path": str(draft_path),
        "seal_grade": grade.value,
        "seal_label": DELIVERY_GRADE_LABELS.get(grade.value, grade.value),
        "verification_status": v_status.value,
        "evidence_coverage_ratio": coverage_ratio,
        "cited_claims": int(cited_claims),
        "total_checked_claims": int(total_checked_claims),
        "verified_citations": int(verified_citations),
        "total_citations": int(total_citations),
        "broken_citations_count": int(broken_citations_count),
        "stale_citations_count": int(stale_citations_count),
        "missing_heading_count": int(missing_heading_count),
        "uncited_claims_count": int(uncited_claims_count),
        "conflict_count": int(conflict_count),
        "tainted_context": bool(tainted_context),
        "verified_files": v_files,
        "missing_files": m_files,
        "stale_unwritten_files": s_files,
        "seal_digest": seal_digest,
        "verified_at": verified_at or utc_now(),
    }
