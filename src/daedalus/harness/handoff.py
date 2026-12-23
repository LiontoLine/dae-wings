"""Artifact-based cross-session handoff, crash recovery, and Live Steering for Dots.

Long-running personal missions must survive hours or days across process restarts without
relying on unbounded chat histories or lossy LLM-only summaries. Every session ends by
persisting a canonical, SHA-256-verified `ProgressArtifact` into `ContentAddressedBlobStore`,
and every subsequent session cold-starts from:

1. Frozen `MissionConstraints` (with versioned Live Steering overrides),
2. The verified `ProgressArtifact` from the prior session (preserving completed items),
3. Persisted taint status (carried across restarts until explicitly cleared by a human),
4. Any pending `tool_outbox` approval records for this mission.

All mission state transitions pass through `daedalus.domain.fsm.resolve_run_transition`
and commit atomically alongside immutable `EventStore` facts in SQLite Schema v8.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from daedalus.domain.fsm import RUN_TERMINAL, RunState, resolve_run_transition
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import (
    MissionConstraints,
    OutboxStatus,
    PauseReason,
    ProgressArtifact,
    WorkspaceKind,
    classify_pause_block_reason,
    record_to_dict,
)
from daedalus.harness.outbox import OutboxRecord, ToolOutbox
from daedalus.infrastructure.blob_store import BlobRef, ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore

#: Hard caps preventing megabyte chat dumps from masquerading as a ProgressArtifact.
MAX_ARTIFACT_ITEMS = 64
MAX_ARTIFACT_ITEM_CHARS = 500
MAX_ARTIFACT_JSON_BYTES = 32_000


class HandoffError(DaedalusError):
    code = "handoff_error"


class HandoffDriftError(HandoffError):
    code = "handoff_drift_detected"


class DailyBudgetExhausted(HandoffError):
    code = "daily_budget_exhausted"


class MissionAutoResumeBlockedError(HandoffError):
    code = "mission_auto_resume_blocked"


_RUN_EVENT_BY_TARGET: dict[RunState, str] = {
    RunState.PAUSED: "RunPaused",
    RunState.WAITING_EVENT: "RunWaitingEvent",
    RunState.AWAITING_APPROVAL: "RunEscalated",
    RunState.COMPLETED: "RunCompleted",
    RunState.FAILED: "RunFailed",
    RunState.CANCELLED: "RunCancelled",
}

_MISSION_EVENT_BY_TARGET: dict[RunState, str] = {
    RunState.PAUSED: "MissionPaused",
    RunState.WAITING_EVENT: "MissionWaitingEvent",
    RunState.AWAITING_APPROVAL: "MissionPaused",
    RunState.COMPLETED: "MissionCompleted",
    RunState.FAILED: "MissionFailed",
    RunState.CANCELLED: "MissionCancelled",
}


@dataclass(frozen=True, slots=True)
class SteeringDirective:
    """Immutable human mid-flight correction bound to a constraints version."""

    steering_id: str
    mission_id: str
    version: int
    actor: str
    instruction: str
    previous_constraints_digest: str
    new_constraints_digest: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "steering_id": self.steering_id,
            "mission_id": self.mission_id,
            "version": self.version,
            "actor": self.actor,
            "instruction": self.instruction,
            "previous_constraints_digest": self.previous_constraints_digest,
            "new_constraints_digest": self.new_constraints_digest,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, mission_id: str = "") -> SteeringDirective:
        return cls(
            steering_id=str(data["steering_id"]),
            mission_id=str(data.get("mission_id") or mission_id),
            version=int(data["version"]),
            actor=str(data["actor"]),
            instruction=str(data["instruction"]),
            previous_constraints_digest=str(data.get("previous_constraints_digest", "")),
            new_constraints_digest=str(data.get("new_constraints_digest", "")),
            created_at=str(data.get("created_at", "")),
        )


def _encode_constraints_envelope(
    *,
    version: int,
    constraints: MissionConstraints,
    steering: tuple[SteeringDirective, ...],
    taint_cleared_at_session: str = "",
) -> str:
    payload = {
        "version": int(version),
        "constraints": constraints.to_dict(),
        "steering": [item.to_dict() for item in steering],
        "taint_cleared_at_session": taint_cleared_at_session,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _decode_constraints_envelope(
    raw_json: str,
    *,
    mission_id: str,
) -> tuple[int, MissionConstraints, tuple[SteeringDirective, ...], str]:
    parsed = json.loads(raw_json or "{}")
    if not isinstance(parsed, dict):
        return 1, MissionConstraints(), (), ""
    if "constraints" in parsed and isinstance(parsed["constraints"], dict):
        version = max(1, int(parsed.get("version", 1)))
        constraints = MissionConstraints.from_dict(parsed["constraints"])
        raw_steering = parsed.get("steering") or []
        steering = tuple(SteeringDirective.from_dict(item, mission_id=mission_id) for item in raw_steering if isinstance(item, dict))
        taint_cleared = str(parsed.get("taint_cleared_at_session", ""))
        return version, constraints, steering, taint_cleared
    return 1, MissionConstraints.from_dict(parsed), (), ""


@dataclass(frozen=True, slots=True)
class MissionRecord:
    mission_id: str
    title: str
    objective: str
    workspace_root: str
    workspace_kind: WorkspaceKind
    status: RunState
    constraints: MissionConstraints
    constraints_version: int
    steering_history: tuple[SteeringDirective, ...]
    taint_cleared_at_session: str
    active_session_id: str
    daily_token_limit: int
    tokens_used_today: int
    budget_day: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "title": self.title,
            "objective": self.objective,
            "workspace_root": self.workspace_root,
            "workspace_kind": self.workspace_kind.value,
            "status": self.status.value,
            "constraints": self.constraints.to_dict(),
            "constraints_digest": self.constraints.digest(),
            "constraints_version": self.constraints_version,
            "steering_history": [item.to_dict() for item in self.steering_history],
            "active_session_id": self.active_session_id,
            "daily_token_limit": self.daily_token_limit,
            "tokens_used_today": self.tokens_used_today,
            "budget_day": self.budget_day,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @staticmethod
    def from_row(row: Any) -> MissionRecord:
        data = dict(row)
        mission_id = str(data["mission_id"])
        version, constraints, steering, taint_cleared = _decode_constraints_envelope(
            str(data["constraints_json"] or "{}"),
            mission_id=mission_id,
        )
        return MissionRecord(
            mission_id=mission_id,
            title=str(data["title"] or ""),
            objective=str(data["objective"]),
            workspace_root=str(data["workspace_root"] or ""),
            workspace_kind=WorkspaceKind(str(data["workspace_kind"])),
            status=RunState(str(data["status"])),
            constraints=constraints,
            constraints_version=version,
            steering_history=steering,
            taint_cleared_at_session=taint_cleared,
            active_session_id=str(data["active_session_id"] or ""),
            daily_token_limit=int(data["daily_token_limit"]),
            tokens_used_today=int(data["tokens_used_today"]),
            budget_day=str(data["budget_day"] or ""),
            created_at=str(data["created_at"] or ""),
            updated_at=str(data["updated_at"] or ""),
        )


@dataclass(frozen=True, slots=True)
class SessionRecord:
    session_id: str
    mission_id: str
    parent_session_id: str
    status: RunState
    spec_digest: str
    progress_blob_sha256: str
    tainted: bool
    turn_count: int
    tokens_used: int
    started_at: str
    finished_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return record_to_dict(self)

    @staticmethod
    def from_row(row: Any) -> SessionRecord:
        data = dict(row)
        return SessionRecord(
            session_id=str(data["session_id"]),
            mission_id=str(data["mission_id"]),
            parent_session_id=str(data["parent_session_id"] or ""),
            status=RunState(str(data["status"])),
            spec_digest=str(data["spec_digest"] or ""),
            progress_blob_sha256=str(data["progress_blob_sha256"] or ""),
            tainted=bool(data["tainted"]),
            turn_count=int(data["turn_count"]),
            tokens_used=int(data["tokens_used"]),
            started_at=str(data["started_at"] or ""),
            finished_at=str(data["finished_at"] or ""),
            updated_at=str(data["updated_at"] or ""),
        )


def _clean_items(items: tuple[str, ...]) -> tuple[str, ...]:
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in items:
        text = " ".join(str(raw).strip().split())
        if not text:
            continue
        clipped = text[:MAX_ARTIFACT_ITEM_CHARS]
        if clipped not in seen:
            seen.add(clipped)
            cleaned.append(clipped)
        if len(cleaned) >= MAX_ARTIFACT_ITEMS:
            break
    return tuple(cleaned)


def _normalize_items_lossless(items: tuple[str, ...]) -> tuple[str, ...]:
    """Normalize whitespace and deduplicate WITHOUT truncating at 64 items / 500 chars.

    Allows `checkpoint_turn` / `record_handoff` to archive the FULL un-truncated snapshot
    (including item #65+) BEFORE deterministic compaction shrinks the active working summary.
    """
    seen: set[str] = set()
    normalized: list[str] = []
    for raw in items:
        text = " ".join(str(raw).strip().split())
        if not text or text in seen:
            continue
        seen.add(text)
        normalized.append(text)
    return tuple(normalized)


def validate_progress_artifact(
    artifact: ProgressArtifact,
    *,
    expected_mission_id: str,
    expected_session_id: str,
    expected_constraints_digest: str = "",
    previous: ProgressArtifact | None = None,
    allow_completed_reset: bool = False,
) -> None:
    """Validate structural bounds, identity binding, and anti-drift monotonicity."""
    if artifact.mission_id != expected_mission_id:
        raise HandoffDriftError(f"progress artifact mission_id mismatch: {artifact.mission_id!r} != {expected_mission_id!r}")
    if artifact.session_id != expected_session_id:
        raise HandoffDriftError(f"progress artifact session_id mismatch: {artifact.session_id!r} != {expected_session_id!r}")
    if expected_constraints_digest and artifact.constraints_digest != expected_constraints_digest:
        raise HandoffDriftError("progress artifact constraints_digest drifted from active mission constraints")

    for label, values in (
        ("completed_items", artifact.completed_items),
        ("pending_items", artifact.pending_items),
        ("verified_facts", artifact.verified_facts),
        ("open_blockers", artifact.open_blockers),
    ):
        if len(values) > MAX_ARTIFACT_ITEMS:
            raise HandoffDriftError(f"{label} exceeds {MAX_ARTIFACT_ITEMS} items")
        for item in values:
            if len(str(item)) > MAX_ARTIFACT_ITEM_CHARS:
                raise HandoffDriftError(f"{label} item exceeds {MAX_ARTIFACT_ITEM_CHARS} characters")

    encoded = json.dumps(artifact.to_dict(), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_ARTIFACT_JSON_BYTES:
        raise HandoffDriftError(f"progress artifact serialized size {len(encoded)} exceeds {MAX_ARTIFACT_JSON_BYTES}")

    completed_set = set(artifact.completed_items)
    overlap = completed_set & set(artifact.pending_items)
    if overlap:
        raise HandoffDriftError(f"completed items reappeared in pending_items: {sorted(overlap)[:3]}")

    if previous is not None and not allow_completed_reset:
        missing = [item for item in previous.completed_items if item not in completed_set]
        if missing:
            raise HandoffDriftError(f"previously verified completed items dropped silently: {missing[:3]}")


def _artifact_json_size(artifact: ProgressArtifact) -> int:
    return len(json.dumps(artifact.to_dict(), ensure_ascii=False).encode("utf-8"))


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def extract_archive_blob_shas(progress: ProgressArtifact | None) -> tuple[str, ...]:
    """Extract all full 64-hex `archive_blob:<sha256>` digests referenced by a progress artifact."""
    if progress is None:
        return ()
    found: list[str] = []
    for fact in progress.verified_facts:
        text = str(fact or "").strip()
        if text.startswith("archive_blob:"):
            digest = text[len("archive_blob:") :].strip().lower()
            if _is_sha256_hex(digest) and digest not in found:
                found.append(digest)
    return tuple(found)


def _artifact_needs_compaction(artifact: ProgressArtifact, max_bytes: int) -> bool:
    if _artifact_json_size(artifact) > max_bytes:
        return True
    for values in (
        artifact.completed_items,
        artifact.pending_items,
        artifact.verified_facts,
        artifact.open_blockers,
    ):
        if len(values) > MAX_ARTIFACT_ITEMS:
            return True
        for item in values:
            if len(str(item)) > MAX_ARTIFACT_ITEM_CHARS:
                return True
    return False


def compact_progress_artifact(
    artifact: ProgressArtifact,
    *,
    max_bytes: int = MAX_ARTIFACT_JSON_BYTES,
    blob_store: ContentAddressedBlobStore | None = None,
) -> tuple[ProgressArtifact, BlobRef | None, bool]:
    """Deterministically compact an oversized or over-limit ProgressArtifact below all bounds.

    Archives the full pre-compaction snapshot to `blob_store` (when supplied) under a full
    64-hex `archive_blob:<sha256>` handle so evicted history remains retrievable via `blob_read`.
    Guarantees every list <= MAX_ARTIFACT_ITEMS, every item <= MAX_ARTIFACT_ITEM_CHARS,
    and serialized UTF-8 JSON <= `max_bytes`.
    Returns `(compacted_artifact, archive_blob_ref, completed_items_trimmed)`.
    """
    if not _artifact_needs_compaction(artifact, max_bytes):
        return artifact, None, False

    archive_ref: BlobRef | None = None
    archive_marker = ""
    if blob_store is not None:
        archive_ref = blob_store.put_json(artifact.to_dict())
        archive_marker = f"archive_blob:{archive_ref.sha256}"

    completed = [str(x) for x in artifact.completed_items]
    pending = [str(x) for x in artifact.pending_items]
    facts = [str(x) for x in artifact.verified_facts]
    blockers = [str(x) for x in artifact.open_blockers]
    if archive_marker and archive_marker not in facts:
        facts.append(archive_marker)

    def _build() -> ProgressArtifact:
        return ProgressArtifact(
            mission_id=artifact.mission_id,
            session_id=artifact.session_id,
            completed_items=tuple(completed),
            pending_items=tuple(pending),
            verified_facts=tuple(facts),
            open_blockers=tuple(blockers),
            constraints_digest=artifact.constraints_digest,
        )

    def _clip_list(items: list[str], limit: int) -> bool:
        changed = False
        for idx, text in enumerate(items):
            if len(text) > limit and not text.startswith(("archive_blob:", "awaiting_approval:")):
                items[idx] = text[: limit - 1] + "…"
                changed = True
        return changed

    completed_trimmed = False

    # Stage 0: Enforce hard structural item-length and 64-item caps BEFORE byte compaction.
    if _clip_list(completed, MAX_ARTIFACT_ITEM_CHARS):
        completed_trimmed = True
    _clip_list(pending, MAX_ARTIFACT_ITEM_CHARS)
    _clip_list(facts, MAX_ARTIFACT_ITEM_CHARS)
    _clip_list(blockers, MAX_ARTIFACT_ITEM_CHARS)

    while len(facts) > MAX_ARTIFACT_ITEMS:
        drop_idx = next(
            (i for i, f in enumerate(facts) if f != archive_marker and not f.startswith("archive_blob:")),
            0,
        )
        if archive_marker and facts[drop_idx] == archive_marker and len(facts) > 1:
            drop_idx = 1 if drop_idx == 0 else 0
        facts.pop(drop_idx)

    while len(blockers) > MAX_ARTIFACT_ITEMS:
        non_appr = [i for i, b in enumerate(blockers) if not b.startswith("awaiting_approval:")]
        blockers.pop(non_appr[0] if non_appr else 0)

    while len(pending) > MAX_ARTIFACT_ITEMS:
        pending.pop(0)

    while len(completed) > MAX_ARTIFACT_ITEMS:
        completed.pop(0)
        completed_trimmed = True

    # Stage 1: trim verbose verified_facts strings, then drop oldest verified_facts (keep archive marker)
    if _artifact_json_size(_build()) > max_bytes:
        _clip_list(facts, 180)
    while _artifact_json_size(_build()) > max_bytes and len(facts) > (1 if archive_marker else 0):
        drop_idx = 0
        if archive_marker and facts[0] == archive_marker and len(facts) > 1:
            drop_idx = 1
        facts.pop(drop_idx)

    # Stage 2: trim non-approval open_blockers and verbose pending_items
    if _artifact_json_size(_build()) > max_bytes:
        _clip_list(blockers, 160)
    while _artifact_json_size(_build()) > max_bytes:
        non_appr = [i for i, b in enumerate(blockers) if not b.startswith("awaiting_approval:")]
        if not non_appr:
            break
        blockers.pop(non_appr[0])

    if _artifact_json_size(_build()) > max_bytes:
        _clip_list(pending, 160)
    while _artifact_json_size(_build()) > max_bytes and len(pending) > 4:
        pending.pop(0)

    # Stage 3: if completed_items alone still blow max_bytes, shorten/evict oldest completed items
    # (full pre-compaction completed list is safely archived in `archive_ref`).
    if _artifact_json_size(_build()) > max_bytes and _clip_list(completed, 180):
        completed_trimmed = True
    while _artifact_json_size(_build()) > max_bytes and len(completed) > 1:
        completed.pop(0)
        completed_trimmed = True
    while _artifact_json_size(_build()) > max_bytes and pending:
        pending.pop(0)
    while _artifact_json_size(_build()) > max_bytes and len(blockers) > 1:
        blockers.pop(0)

    # Ensure dedup between completed and pending after any clipping
    c_set = set(completed)
    pending = [p for p in pending if p not in c_set]
    return _build(), archive_ref, completed_trimmed


def merge_progress_artifact(
    previous: ProgressArtifact | None,
    *,
    mission_id: str,
    session_id: str,
    constraints_digest: str,
    completed_items: tuple[str, ...] = (),
    pending_items: tuple[str, ...] = (),
    verified_facts: tuple[str, ...] = (),
    open_blockers: tuple[str, ...] = (),
) -> ProgressArtifact:
    """Build a monotonically merged `ProgressArtifact` preserving ALL prior & new facts before archival."""
    prior_completed = previous.completed_items if previous is not None else ()
    prior_facts = previous.verified_facts if previous is not None else ()
    merged_completed = _normalize_items_lossless((*prior_completed, *completed_items))
    completed_set = set(merged_completed)
    filtered_pending = _normalize_items_lossless(tuple(item for item in pending_items if " ".join(str(item).strip().split()) not in completed_set))
    merged_facts = _normalize_items_lossless((*prior_facts, *verified_facts))
    cleaned_blockers = _normalize_items_lossless(open_blockers)
    return ProgressArtifact(
        mission_id=mission_id,
        session_id=session_id,
        completed_items=merged_completed,
        pending_items=filtered_pending,
        verified_facts=merged_facts,
        open_blockers=cleaned_blockers,
        constraints_digest=constraints_digest,
    )


@dataclass(frozen=True, slots=True)
class ColdStartBundle:
    """Constant-bounded briefing injected when starting or resuming any session."""

    mission: MissionRecord
    session: SessionRecord
    previous_progress: ProgressArtifact | None
    inherited_taint: bool
    pending_outbox: tuple[OutboxRecord, ...]
    remaining_daily_tokens: int | None

    def render_system_brief(self, *, max_chars: int = 8000, sandbox_summary: str = "") -> str:
        """Render a compact deterministic briefing immune to multi-session context bloat."""
        m = self.mission
        c = m.constraints
        lines: list[str] = [
            f"MISSION_ID: {m.mission_id}",
            f"SESSION_ID: {self.session.session_id}",
            f"TITLE: {m.title or m.mission_id}",
            f"OBJECTIVE: {m.objective}",
            f"WORKSPACE: kind={m.workspace_kind.value} root={m.workspace_root or '(ephemeral)'}",
            (
                f"CONSTRAINTS: version={m.constraints_version} digest={c.digest()[:16]} "
                f"max_turns={c.max_turns_per_session} max_tokens={c.max_tokens_per_session}"
            ),
            f"ALLOWED_TOOLS: {', '.join(c.allowed_tools) or '(any registered)'}",
        ]
        if sandbox_summary.strip():
            lines.append(f"SANDBOX: {sandbox_summary.strip()}")
        if c.writable_paths:
            lines.append(f"WRITABLE_PATHS: {', '.join(c.writable_paths)} (sources/ is always read-only)")
        if c.allowed_egress_domains:
            lines.append(f"ALLOWED_EGRESS: domains={', '.join(c.allowed_egress_domains)} methods={', '.join(c.allowed_egress_methods)}")
        elif "web_fetch" in c.allowed_tools or "browser_browse" in c.allowed_tools:
            lines.append("ALLOWED_EGRESS: (none configured — external web requests will be denied until operator adds allowed_egress_domains)")
        if self.remaining_daily_tokens is not None:
            lines.append(f"REMAINING_DAILY_TOKENS: {self.remaining_daily_tokens}")
        if self.inherited_taint:
            lines.append(
                "SECURITY_TAINT: ACTIVE — prior untrusted external data entered this mission; "
                "all L2/L3 external or privileged actions require human approval."
            )

        if self.previous_progress is not None:
            p = self.previous_progress
            lines.append("VERIFIED_PROGRESS_HANDOFF:")
            if p.completed_items:
                lines.append("  COMPLETED (DO NOT REDO):")
                lines.extend(f"    - {item}" for item in p.completed_items[:20])
            if p.pending_items:
                lines.append("  PENDING:")
                lines.extend(f"    - {item}" for item in p.pending_items[:20])
            if p.verified_facts:
                lines.append("  VERIFIED_FACTS:")
                lines.extend(f"    - {item}" for item in p.verified_facts[:20])
            if p.open_blockers:
                lines.append("  OPEN_BLOCKERS:")
                lines.extend(f"    - {item}" for item in p.open_blockers[:10])

        if m.steering_history:
            lines.append("HUMAN_STEERING_DIRECTIVES (AUTHORITATIVE):")
            for directive in m.steering_history[-8:]:
                lines.append(f"  - [v{directive.version} by {directive.actor}] {directive.instruction}")

        if self.pending_outbox:
            lines.append("PENDING_APPROVAL_OUTBOX:")
            for rec in self.pending_outbox[:8]:
                lines.append(f"  - outbox_id={rec.outbox_id} tool={rec.tool_name} status={rec.status.value} args_digest={rec.args_digest[:12]}")

        text = "\n".join(lines)
        if len(text) > max_chars:
            return text[: max_chars - 24] + "\n...[brief truncated]..."
        return text


class MissionManager:
    """Event-sourced coordinator for standing personal missions and cross-session handoffs."""

    def __init__(
        self,
        store: EventStore,
        blob_store: ContentAddressedBlobStore,
        *,
        outbox: ToolOutbox | None = None,
    ) -> None:
        self.store = store
        self.blob_store = blob_store
        self.outbox = outbox
        self._ensure_archive_index_table()

    def _ensure_archive_index_table(self) -> None:
        """Run one-time legacy backfill into the Schema v9 `mission_archive_index` table."""
        with self.store.transaction() as conn:
            meta_row = conn.execute("SELECT value FROM harness_meta WHERE key = 'archive_index_backfilled_v1'").fetchone()
            index_has_rows = conn.execute("SELECT 1 FROM mission_archive_index LIMIT 1").fetchone() is not None
            sessions_exist = conn.execute("SELECT 1 FROM sessions LIMIT 1").fetchone() is not None
            # Run backfill once on upgraded DBs (or if archive index was cleared while sessions exist);
            # skip scanning historical events on normal warm startups!
            if meta_row is None or (not index_has_rows and sessions_exist):
                legacy_rows = conn.execute(
                    """
                    SELECT e.event_id, e.execution_id, e.event_type, e.payload, e.timestamp,
                           s.mission_id, s.tainted AS session_tainted
                    FROM events e
                    JOIN sessions s ON s.session_id = e.execution_id
                    WHERE e.event_type IN ('SessionTurnCompleted', 'SessionHandoffRecorded')
                      AND e.payload LIKE '%archive_blob_sha256%'
                    """
                ).fetchall()
                for r in legacy_rows:
                    try:
                        data = json.loads(str(r["payload"] or "{}"))
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(data, dict):
                        continue
                    arch_sha = str(data.get("archive_blob_sha256") or "").strip().lower()
                    if not _is_sha256_hex(arch_sha):
                        continue
                    mid = str(data.get("mission_id") or r["mission_id"] or "")
                    sid = str(r["execution_id"] or "")
                    if not mid or not sid:
                        continue
                    ev_tainted = bool(data.get("tainted", False)) or bool(r["session_tainted"])
                    arch_type = "handoff_compaction" if str(r["event_type"]) == "SessionHandoffRecorded" else "checkpoint_compaction"
                    self._record_archive_index_in_tx(
                        conn,
                        mission_id=mid,
                        session_id=sid,
                        blob_sha256=arch_sha,
                        archive_type=arch_type,
                        tainted=ev_tainted,
                        created_at=str(r["timestamp"] or ""),
                        source_event_id=f"legacy_backfill:{r['event_id']}",
                    )
                conn.execute(
                    """
                    INSERT INTO harness_meta (key, value) VALUES ('archive_index_backfilled_v1', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (utc_now(),),
                )

    def _record_archive_index_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        mission_id: str,
        session_id: str,
        blob_sha256: str,
        archive_type: str = "progress_compaction",
        tainted: bool = False,
        created_at: str = "",
        source_event_id: str = "",
    ) -> None:
        digest = str(blob_sha256 or "").strip().lower()
        if not _is_sha256_hex(digest):
            return
        conn.execute(
            """
            INSERT INTO mission_archive_index (
                mission_id, session_id, blob_sha256, archive_type,
                tainted, created_at, source_event_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mission_id, blob_sha256) DO UPDATE SET
                tainted = MAX(mission_archive_index.tainted, excluded.tainted)
            """,
            (
                mission_id,
                session_id,
                digest,
                archive_type,
                1 if tainted else 0,
                created_at or utc_now(),
                source_event_id[:120],
            ),
        )

    def _record_blob_row(self, conn: sqlite3.Connection, ref: BlobRef, now: str) -> None:
        conn.execute(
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

    def _append_mission_event(
        self,
        *,
        mission_id: str,
        execution_id: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
    ) -> None:
        self.store.append_in_transaction(
            aggregate_id=f"mission:{mission_id}",
            execution_id=execution_id or mission_id,
            event_type=event_type,
            actor=actor,
            payload=payload,
        )

    def _append_session_event(
        self,
        *,
        session_id: str,
        mission_id: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
    ) -> None:
        self.store.append_in_transaction(
            aggregate_id=f"session:{session_id}",
            execution_id=session_id,
            event_type=event_type,
            actor=actor,
            payload={"mission_id": mission_id, **payload},
        )

    def get_mission(self, mission_id: str) -> MissionRecord | None:
        row = self.store.connection.execute(
            "SELECT * FROM missions WHERE mission_id = ?",
            (mission_id,),
        ).fetchone()
        return MissionRecord.from_row(row) if row else None

    def get_session(self, session_id: str) -> SessionRecord | None:
        row = self.store.connection.execute(
            "SELECT * FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        return SessionRecord.from_row(row) if row else None

    def list_sessions(self, mission_id: str) -> list[SessionRecord]:
        rows = self.store.connection.execute(
            "SELECT * FROM sessions WHERE mission_id = ? ORDER BY rowid ASC",
            (mission_id,),
        ).fetchall()
        return [SessionRecord.from_row(row) for row in rows]

    def load_progress(self, session: SessionRecord) -> ProgressArtifact | None:
        """Fault-tolerant progress loader: falls back across prior checkpoints and ancestor sessions."""
        return self._load_last_valid_progress(
            self.store.connection,
            session,
            expected_mission_id=session.mission_id,
        )

    def authorized_archive_blobs(self, mission_id: str) -> dict[str, bool]:
        """O(1) indexed control-plane lookup of authoritative archive blobs owned by `mission_id`.

        Strictly trusts control-plane `mission_archive_index` records (never model-authored
        `verified_facts` text markers), preserving sticky taint.
        """
        rows = self.store.connection.execute(
            """
            SELECT blob_sha256, tainted FROM mission_archive_index
            WHERE mission_id = ?
            """,
            (mission_id,),
        ).fetchall()
        authorized: dict[str, bool] = {}
        for row in rows:
            digest = str(row["blob_sha256"] or "").strip().lower()
            if _is_sha256_hex(digest):
                authorized[digest] = bool(authorized.get(digest, False) or bool(row["tainted"]))
        return authorized

    def session_archive_blobs(self, mission_id: str, session_id: str) -> tuple[str, ...]:
        """Return control-plane archive blob digests written for a specific `(mission_id, session_id)`."""
        rows = self.store.connection.execute(
            """
            SELECT blob_sha256 FROM mission_archive_index
            WHERE mission_id = ? AND session_id = ?
            ORDER BY created_at DESC
            """,
            (mission_id, session_id),
        ).fetchall()
        return tuple(str(r["blob_sha256"]).strip().lower() for r in rows if _is_sha256_hex(str(r["blob_sha256"] or "").strip().lower()))

    def create_mission(
        self,
        *,
        objective: str,
        title: str = "",
        workspace_root: str = "",
        workspace_kind: WorkspaceKind = WorkspaceKind.LOCAL_DIR,
        constraints: MissionConstraints | None = None,
        daily_token_limit: int | None = None,
        actor: str = "user",
        mission_id: str = "",
    ) -> MissionRecord:
        clean_obj = objective.strip()
        if not clean_obj:
            raise HandoffError("mission objective must be non-empty")
        cfg = constraints or MissionConstraints()
        mid = mission_id.strip() or new_id("mission")
        now = utc_now()
        today = now[:10]
        effective_daily = cfg.max_daily_tokens if daily_token_limit is None else max(0, int(daily_token_limit))
        envelope = _encode_constraints_envelope(version=1, constraints=cfg, steering=())

        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO missions (
                    mission_id, title, objective, workspace_root, workspace_kind,
                    status, constraints_json, active_session_id,
                    daily_token_limit, tokens_used_today, budget_day,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, 0, ?, ?, ?)
                """,
                (
                    mid,
                    title.strip()[:160],
                    clean_obj,
                    workspace_root,
                    workspace_kind.value,
                    RunState.PENDING.value,
                    envelope,
                    effective_daily,
                    today,
                    now,
                    now,
                ),
            )
            self._append_mission_event(
                mission_id=mid,
                execution_id=mid,
                event_type="MissionCreated",
                actor=actor,
                payload={
                    "title": title.strip()[:160],
                    "objective": clean_obj,
                    "workspace_kind": workspace_kind.value,
                    "constraints_version": 1,
                    "constraints_digest": cfg.digest(),
                    "daily_token_limit": effective_daily,
                },
            )
            row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (mid,),
            ).fetchone()
            return MissionRecord.from_row(row)

    def pause_block_reason_in_tx(self, conn: sqlite3.Connection, mission_id: str) -> str:
        """Authoritative mission pause check inside a DB connection/transaction.

        Includes resumption/reopening/completion events so a historical pause cleared
        by `MissionResumed` or `MissionReopened` never poisons subsequent scheduled runs.
        """
        row = conn.execute(
            """
            SELECT event_type, actor, payload
            FROM events
            WHERE aggregate_id = ?
              AND event_type IN (
                  'MissionPaused', 'MissionResumed', 'MissionReopened',
                  'RunStarted', 'MissionCompleted', 'MissionFailed', 'MissionCancelled'
              )
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (f"mission:{mission_id}",),
        ).fetchone()
        if row is None or str(row["event_type"]) != "MissionPaused":
            return ""
        try:
            payload = json.loads(str(row["payload"] or "{}"))
            if not isinstance(payload, dict):
                payload = {}
        except json.JSONDecodeError:
            payload = {}
        return classify_pause_block_reason(
            str(row["actor"] or ""),
            str(payload.get("reason") or ""),
            payload,
        )

    def pause_block_reason(self, mission_id: str) -> str:
        """Return block code (`''` if auto-resumable) for a mission's current pause state."""
        return self.pause_block_reason_in_tx(self.store.connection, mission_id)

    def start_session(
        self,
        mission_id: str,
        *,
        actor: str = "harness",
        now_override: str = "",
        allow_resume_from_user_pause: bool = True,
    ) -> tuple[SessionRecord, ColdStartBundle]:
        """Start or resume a bounded session with verified cold-start handoff context."""
        now = now_override or utc_now()
        today = now[:10]
        is_auto_trigger = (not allow_resume_from_user_pause) or str(actor or "").strip().lower().startswith("trigger:")

        with self.store.transaction() as conn:
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            if m_row is None:
                raise HandoffError(f"unknown mission_id: {mission_id!r}")
            mission = MissionRecord.from_row(m_row)
            if mission.status in RUN_TERMINAL:
                raise HandoffError(f"cannot start session on terminal mission {mission_id!r} (status={mission.status.value})")
            if is_auto_trigger:
                # Re-check pause / approval / event-wait authority INSIDE the write transaction
                # so a user clicking Pause between trigger dispatch and worker execution NEVER races!
                if mission.status is RunState.AWAITING_APPROVAL:
                    raise MissionAutoResumeBlockedError("mission_awaiting_approval")
                if mission.status is RunState.WAITING_EVENT:
                    raise MissionAutoResumeBlockedError("mission_waiting_event")
                if mission.status is RunState.PAUSED:
                    block_code = self.pause_block_reason_in_tx(conn, mission_id)
                    if block_code:
                        raise MissionAutoResumeBlockedError(block_code)
            if mission.status is RunState.RUNNING and mission.active_session_id:
                active_row = conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (mission.active_session_id,),
                ).fetchone()
                if active_row is not None and SessionRecord.from_row(active_row).status is RunState.RUNNING:
                    raise HandoffError(
                        f"mission {mission_id!r} already has active RUNNING session "
                        f"{mission.active_session_id!r}; call recover_crashed_session() first"
                    )

            # Daily token rollover & enforcement.
            tokens_today = mission.tokens_used_today if mission.budget_day == today else 0
            if mission.daily_token_limit > 0 and tokens_today >= mission.daily_token_limit:
                raise DailyBudgetExhausted(
                    f"mission {mission_id!r} exhausted daily token limit ({tokens_today}/{mission.daily_token_limit} on {today})"
                )

            # Validate FSM transition to RUNNING.
            if mission.status is RunState.PENDING:
                next_state = resolve_run_transition(mission.status, "RunStarted")
                mission_event = "RunStarted"
            elif mission.status is RunState.RUNNING:
                next_state = RunState.RUNNING
                mission_event = ""
            else:
                next_state = resolve_run_transition(mission.status, "RunResumed")
                mission_event = "MissionResumed"

            # Load prior session, verified ProgressArtifact, and persistent taint state.
            parent_session_id = mission.active_session_id
            previous_progress: ProgressArtifact | None = None
            inherited_taint = False
            if parent_session_id:
                prev_row = conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (parent_session_id,),
                ).fetchone()
                if prev_row is not None:
                    prev_session = SessionRecord.from_row(prev_row)
                    if prev_session.progress_blob_sha256:
                        previous_progress = self._load_last_valid_progress(
                            conn,
                            prev_session,
                            expected_mission_id=mission_id,
                        )
                    if prev_session.tainted and mission.taint_cleared_at_session != prev_session.session_id:
                        inherited_taint = True

            session_id = new_id("sess")
            spec_digest = mission.constraints.digest()
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, mission_id, parent_session_id, status,
                    spec_digest, progress_blob_sha256, tainted,
                    turn_count, tokens_used, started_at, finished_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, '', ?)
                """,
                (
                    session_id,
                    mission_id,
                    parent_session_id,
                    RunState.RUNNING.value,
                    spec_digest,
                    "",
                    1 if inherited_taint else 0,
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE missions
                SET status = ?, active_session_id = ?, tokens_used_today = ?,
                    budget_day = ?, updated_at = ?
                WHERE mission_id = ?
                """,
                (next_state.value, session_id, tokens_today, today, now, mission_id),
            )
            if mission_event:
                self._append_mission_event(
                    mission_id=mission_id,
                    execution_id=session_id,
                    event_type=mission_event,
                    actor=actor,
                    payload={
                        "session_id": session_id,
                        "parent_session_id": parent_session_id,
                        "constraints_version": mission.constraints_version,
                        "constraints_digest": spec_digest,
                        "inherited_taint": inherited_taint,
                    },
                )
            self._append_session_event(
                session_id=session_id,
                mission_id=mission_id,
                event_type="SessionStarted",
                actor=actor,
                payload={
                    "parent_session_id": parent_session_id,
                    "constraints_version": mission.constraints_version,
                    "spec_digest": spec_digest,
                    "inherited_taint": inherited_taint,
                    "has_previous_progress": previous_progress is not None,
                },
            )
            updated_mission = MissionRecord.from_row(
                conn.execute(
                    "SELECT * FROM missions WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            )
            session = SessionRecord.from_row(
                conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
            )

        pending_outbox = self._pending_outbox_for_mission(mission_id)
        remaining_daily = (
            max(0, updated_mission.daily_token_limit - updated_mission.tokens_used_today) if updated_mission.daily_token_limit > 0 else None
        )
        bundle = ColdStartBundle(
            mission=updated_mission,
            session=session,
            previous_progress=previous_progress,
            inherited_taint=inherited_taint,
            pending_outbox=pending_outbox,
            remaining_daily_tokens=remaining_daily,
        )
        return session, bundle

    def _pending_outbox_for_mission(self, mission_id: str) -> tuple[OutboxRecord, ...]:
        if self.outbox is None:
            return ()
        rows = self.store.connection.execute(
            """
            SELECT * FROM tool_outbox
            WHERE mission_id = ? AND status IN (?, ?)
            ORDER BY created_at ASC
            """,
            (mission_id, OutboxStatus.AWAITING_APPROVAL.value, OutboxStatus.PENDING.value),
        ).fetchall()
        return tuple(OutboxRecord.from_row(row) for row in rows)

    def _load_last_valid_progress(
        self,
        conn: sqlite3.Connection,
        prev_session: SessionRecord,
        *,
        expected_mission_id: str,
        max_ancestor_depth: int = 32,
    ) -> ProgressArtifact | None:
        """Load the latest valid progress artifact across checkpoints and parent_session_id ancestors."""
        visited: set[str] = set()
        current: SessionRecord | None = prev_session
        depth = 0
        while current is not None and current.session_id not in visited and depth < max_ancestor_depth:
            visited.add(current.session_id)
            depth += 1
            candidate_shas: list[str] = []
            if current.progress_blob_sha256:
                candidate_shas.append(current.progress_blob_sha256)
            for ev in reversed(self.store.events_for(f"session:{current.session_id}")):
                if ev.event_type not in {"SessionTurnCompleted", "SessionHandoffRecorded"}:
                    continue
                sha = str(ev.payload.get("progress_blob_sha256") or "").strip()
                if sha and sha not in candidate_shas:
                    candidate_shas.append(sha)
                if len(candidate_shas) >= 64:
                    break

            for sha in candidate_shas:
                try:
                    raw = self.blob_store.get_json(sha)
                    if not isinstance(raw, dict):
                        continue
                    art = ProgressArtifact.from_dict(raw)
                    # Proactively compact legacy oversized checkpoints instead of entering a crash loop.
                    if _artifact_needs_compaction(art, MAX_ARTIFACT_JSON_BYTES):
                        art, _arch, _trimmed = compact_progress_artifact(
                            art,
                            max_bytes=MAX_ARTIFACT_JSON_BYTES,
                            blob_store=self.blob_store,
                        )
                    validate_progress_artifact(
                        art,
                        expected_mission_id=expected_mission_id,
                        expected_session_id=current.session_id,
                    )
                    return art
                except Exception:  # noqa: BLE001 - try older valid checkpoint or ancestor session
                    continue

            if not current.parent_session_id:
                break
            parent_row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (current.parent_session_id,),
            ).fetchone()
            current = SessionRecord.from_row(parent_row) if parent_row is not None else None
        return None

    def latch_session_taint(self, session_id: str) -> None:
        """Persist first exposure even if an external pause closes the turn before checkpoint."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT mission_id, tainted FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is None:
                raise HandoffError(f"unknown session_id: {session_id!r}")
            if row["tainted"]:
                return
            conn.execute("UPDATE sessions SET tainted = 1, updated_at = ? WHERE session_id = ?", (utc_now(), session_id))
            self._append_session_event(
                session_id=session_id,
                mission_id=row["mission_id"],
                event_type="AuditNote",
                actor="agent_loop",
                payload={"kind": "session_taint_latched", "tainted": True},
            )

    def record_aborted_token_usage(
        self,
        session_id: str,
        *,
        tokens_delta: int,
        turn_count: int = 0,
        actor: str = "harness",
        reason: str = "externally_stopped",
        now_override: str = "",
    ) -> SessionRecord:
        """Account for real LLM tokens already spent before external cancel/pause without touching progress/status."""
        delta = max(0, int(tokens_delta))
        now = now_override or utc_now()
        with self.store.transaction() as conn:
            s_row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if s_row is None:
                raise HandoffError(f"unknown session_id: {session_id!r}")
            session = SessionRecord.from_row(s_row)
            if delta == 0:
                return session
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (session.mission_id,),
            ).fetchone()
            mission = MissionRecord.from_row(m_row)
            budget_day = (now_override or session.started_at or now)[:10]
            new_tokens_session = session.tokens_used + delta
            base_today = mission.tokens_used_today if mission.budget_day == budget_day else 0
            new_tokens_today = base_today + delta
            conn.execute(
                """
                UPDATE sessions
                SET turn_count = ?, tokens_used = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (max(session.turn_count, int(turn_count)), new_tokens_session, now, session_id),
            )
            conn.execute(
                """
                UPDATE missions
                SET tokens_used_today = ?, budget_day = ?, updated_at = ?
                WHERE mission_id = ?
                """,
                (new_tokens_today, budget_day, now, session.mission_id),
            )
            self._append_session_event(
                session_id=session_id,
                mission_id=session.mission_id,
                event_type="AuditNote",
                actor=actor,
                payload={
                    "kind": "session_usage_settled",
                    "tokens_delta": delta,
                    "tokens_total": new_tokens_session,
                    "turn_count": max(session.turn_count, int(turn_count)),
                    "reason": str(reason or "externally_stopped")[:200],
                },
            )
            updated = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            return SessionRecord.from_row(updated)

    def checkpoint_turn(
        self,
        session_id: str,
        *,
        turn_count: int,
        tokens_delta: int,
        tainted: bool,
        progress: ProgressArtifact | None = None,
        actor: str = "harness",
        summary: str = "",
        now_override: str = "",
    ) -> SessionRecord:
        """Persist turn counters, taint flag, and validated/bounded progress artifact mid-session."""
        now = now_override or utc_now()

        with self.store.transaction() as conn:
            s_row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if s_row is None:
                raise HandoffError(f"unknown session_id: {session_id!r}")
            session = SessionRecord.from_row(s_row)
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (session.mission_id,),
            ).fetchone()
            mission = MissionRecord.from_row(m_row)
            if mission.active_session_id and mission.active_session_id != session.session_id:
                raise HandoffDriftError(f"session {session_id!r} lost ownership of mission {mission.mission_id!r}")
            if mission.status is not RunState.RUNNING or session.status is not RunState.RUNNING:
                raise HandoffDriftError(
                    f"session {session_id!r} cannot checkpoint while mission={mission.status.value}, session={session.status.value}"
                )

            blob_ref: BlobRef | None = None
            archive_ref: BlobRef | None = None
            if progress is not None:
                bounded_progress, archive_ref, _trimmed = compact_progress_artifact(
                    progress,
                    max_bytes=MAX_ARTIFACT_JSON_BYTES,
                    blob_store=self.blob_store,
                )
                try:
                    validate_progress_artifact(
                        bounded_progress,
                        expected_mission_id=mission.mission_id,
                        expected_session_id=session.session_id,
                    )
                    blob_ref = self.blob_store.put_json(bounded_progress.to_dict())
                except HandoffDriftError:
                    # Keep the last valid checkpoint blob intact rather than overwriting with an invalid one.
                    blob_ref = None
                    archive_ref = None

            if archive_ref is not None:
                self._record_blob_row(conn, archive_ref, now)
                self._record_archive_index_in_tx(
                    conn,
                    mission_id=mission.mission_id,
                    session_id=session.session_id,
                    blob_sha256=archive_ref.sha256,
                    archive_type="progress_checkpoint_compaction",
                    tainted=bool(session.tainted or tainted),
                    created_at=now,
                    source_event_id=f"turn:{int(turn_count)}",
                )
            if blob_ref is not None:
                self._record_blob_row(conn, blob_ref, now)

            budget_day = (now_override or session.started_at or now)[:10]
            new_tokens_session = session.tokens_used + max(0, int(tokens_delta))
            base_today = mission.tokens_used_today if mission.budget_day == budget_day else 0
            new_tokens_today = base_today + max(0, int(tokens_delta))
            merged_taint = session.tainted or bool(tainted)
            progress_sha = blob_ref.sha256 if blob_ref is not None else session.progress_blob_sha256

            conn.execute(
                """
                UPDATE sessions
                SET turn_count = ?, tokens_used = ?, tainted = ?,
                    progress_blob_sha256 = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (
                    max(session.turn_count, int(turn_count)),
                    new_tokens_session,
                    1 if merged_taint else 0,
                    progress_sha,
                    now,
                    session_id,
                ),
            )
            conn.execute(
                """
                UPDATE missions
                SET tokens_used_today = ?, budget_day = ?, updated_at = ?
                WHERE mission_id = ?
                """,
                (new_tokens_today, budget_day, now, session.mission_id),
            )
            self._append_session_event(
                session_id=session_id,
                mission_id=session.mission_id,
                event_type="SessionTurnCompleted",
                actor=actor,
                payload={
                    "turn": int(turn_count),
                    "tokens_delta": max(0, int(tokens_delta)),
                    "tokens_total": new_tokens_session,
                    "tainted": merged_taint,
                    "progress_blob_sha256": progress_sha,
                    "archive_blob_sha256": archive_ref.sha256 if archive_ref is not None else "",
                    "summary": summary[:240],
                },
            )
            updated = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            return SessionRecord.from_row(updated)

    def record_handoff(
        self,
        session_id: str,
        artifact: ProgressArtifact,
        *,
        target_status: RunState,
        turn_count: int,
        tokens_used_total: int,
        tainted: bool,
        reason: str = "",
        actor: str = "harness",
        allow_completed_reset: bool = False,
        now_override: str = "",
    ) -> tuple[SessionRecord, MissionRecord, str]:
        """Validate and persist a session's `ProgressArtifact` and transition mission state."""
        if target_status not in _RUN_EVENT_BY_TARGET:
            raise HandoffError(f"unsupported handoff target_status: {target_status.value!r}")

        now = now_override or utc_now()

        with self.store.transaction() as conn:
            s_row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if s_row is None:
                raise HandoffError(f"unknown session_id: {session_id!r}")
            session = SessionRecord.from_row(s_row)
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (session.mission_id,),
            ).fetchone()
            mission = MissionRecord.from_row(m_row)

            if mission.active_session_id and mission.active_session_id != session.session_id:
                raise HandoffDriftError(f"session {session_id!r} lost ownership of mission {mission.mission_id!r}")
            if mission.status is not RunState.RUNNING or session.status is not RunState.RUNNING:
                raise HandoffDriftError(
                    f"session {session_id!r} cannot record handoff while mission={mission.status.value}, session={session.status.value}"
                )

            previous_progress: ProgressArtifact | None = None
            if session.parent_session_id:
                parent_row = conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (session.parent_session_id,),
                ).fetchone()
                if parent_row is not None:
                    previous_progress = self._load_last_valid_progress(
                        conn,
                        SessionRecord.from_row(parent_row),
                        expected_mission_id=mission.mission_id,
                    )

            # Enforce monotonicity BEFORE deterministic compaction so oversized snapshots
            # can NEVER mask silently dropped completed work or completed/pending overlap.
            pre_completed = set(artifact.completed_items)
            pre_overlap = pre_completed & set(artifact.pending_items)
            if pre_overlap:
                raise HandoffDriftError(f"completed items reappeared in pending_items: {sorted(pre_overlap)[:3]}")
            if previous_progress is not None and not allow_completed_reset:
                pre_missing = [item for item in previous_progress.completed_items if item not in pre_completed]
                if pre_missing:
                    raise HandoffDriftError(f"previously verified completed items dropped silently: {pre_missing[:3]}")

            bounded_artifact, archive_ref, compacted_completed = compact_progress_artifact(
                artifact,
                max_bytes=MAX_ARTIFACT_JSON_BYTES,
                blob_store=self.blob_store,
            )
            validate_progress_artifact(
                bounded_artifact,
                expected_mission_id=mission.mission_id,
                expected_session_id=session.session_id,
                expected_constraints_digest=mission.constraints.digest(),
                previous=previous_progress,
                allow_completed_reset=allow_completed_reset or compacted_completed,
            )

            next_state = resolve_run_transition(mission.status, _RUN_EVENT_BY_TARGET[target_status])
            if archive_ref is not None:
                self._record_blob_row(conn, archive_ref, now)
                self._record_archive_index_in_tx(
                    conn,
                    mission_id=mission.mission_id,
                    session_id=session.session_id,
                    blob_sha256=archive_ref.sha256,
                    archive_type="progress_handoff_compaction",
                    tainted=bool(session.tainted or tainted),
                    created_at=now,
                    source_event_id=f"handoff:{next_state.value}",
                )
            ref = self.blob_store.put_json(bounded_artifact.to_dict())
            self._record_blob_row(conn, ref, now)
            artifact = bounded_artifact

            merged_taint = session.tainted or bool(tainted)
            budget_day = (now_override or session.started_at or now)[:10]
            extra_tokens = max(0, int(tokens_used_total) - session.tokens_used)
            base_today = mission.tokens_used_today if mission.budget_day == budget_day else 0
            new_tokens_today = base_today + extra_tokens

            conn.execute(
                """
                UPDATE sessions
                SET status = ?, spec_digest = ?, progress_blob_sha256 = ?,
                    tainted = ?, turn_count = ?, tokens_used = ?,
                    finished_at = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (
                    next_state.value,
                    mission.constraints.digest(),
                    ref.sha256,
                    1 if merged_taint else 0,
                    max(session.turn_count, int(turn_count)),
                    max(session.tokens_used, int(tokens_used_total)),
                    now,
                    now,
                    session_id,
                ),
            )
            conn.execute(
                """
                UPDATE missions
                SET status = ?, tokens_used_today = ?, budget_day = ?, updated_at = ?
                WHERE mission_id = ?
                """,
                (next_state.value, new_tokens_today, budget_day, now, mission.mission_id),
            )
            self._append_session_event(
                session_id=session_id,
                mission_id=mission.mission_id,
                event_type="SessionHandoffRecorded",
                actor=actor,
                payload={
                    "progress_blob_sha256": ref.sha256,
                    "archive_blob_sha256": archive_ref.sha256 if archive_ref is not None else "",
                    "artifact_digest": artifact.digest(),
                    "completed_count": len(artifact.completed_items),
                    "pending_count": len(artifact.pending_items),
                    "tainted": merged_taint,
                    "target_status": next_state.value,
                },
            )
            self._append_session_event(
                session_id=session_id,
                mission_id=mission.mission_id,
                event_type="SessionEnded",
                actor=actor,
                payload={
                    "status": next_state.value,
                    "reason": reason[:240],
                    "turn_count": max(session.turn_count, int(turn_count)),
                    "tokens_used": max(session.tokens_used, int(tokens_used_total)),
                },
            )
            self._append_mission_event(
                mission_id=mission.mission_id,
                execution_id=session_id,
                event_type=_MISSION_EVENT_BY_TARGET[next_state],
                actor=actor,
                payload={
                    "session_id": session_id,
                    "status": next_state.value,
                    "reason": reason[:240],
                    "progress_blob_sha256": ref.sha256,
                },
            )
            updated_session = SessionRecord.from_row(
                conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
            )
            updated_mission = MissionRecord.from_row(
                conn.execute(
                    "SELECT * FROM missions WHERE mission_id = ?",
                    (mission.mission_id,),
                ).fetchone()
            )
            return updated_session, updated_mission, ref.sha256

    def recover_crashed_session(
        self,
        mission_id: str,
        *,
        actor: str = "recovery",
        reason: str = "process_interrupted",
        expected_session_id: str = "",
    ) -> tuple[SessionRecord, MissionRecord]:
        """Reconcile an abruptly crashed RUNNING session back to PAUSED for clean cold restart."""
        now = utc_now()
        with self.store.transaction() as conn:
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            if m_row is None:
                raise HandoffError(f"unknown mission_id: {mission_id!r}")
            mission = MissionRecord.from_row(m_row)
            if mission.status is not RunState.RUNNING:
                raise HandoffError(f"mission {mission_id!r} is not RUNNING (status={mission.status.value})")
            if expected_session_id and mission.active_session_id != expected_session_id:
                raise HandoffError(
                    f"mission {mission_id!r} active_session_id={mission.active_session_id!r} "
                    f"does not match expected_session_id={expected_session_id!r}"
                )
            s_row = (
                conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (mission.active_session_id,),
                ).fetchone()
                if mission.active_session_id
                else None
            )
            if s_row is None:
                # Mission was left RUNNING without a valid session row (corrupted/interrupted cold start).
                next_state = resolve_run_transition(mission.status, "RunPaused")
                conn.execute(
                    "UPDATE missions SET status = ?, updated_at = ? WHERE mission_id = ?",
                    (next_state.value, now, mission_id),
                )
                self._append_mission_event(
                    mission_id=mission_id,
                    execution_id=mission.active_session_id or mission_id,
                    event_type="MissionPaused",
                    actor=actor,
                    payload={"session_id": mission.active_session_id, "reason": reason, "recovered": True},
                )
                updated_mission = MissionRecord.from_row(
                    conn.execute("SELECT * FROM missions WHERE mission_id = ?", (mission_id,)).fetchone()
                )
                synthetic = SessionRecord(
                    session_id=mission.active_session_id or "",
                    mission_id=mission_id,
                    parent_session_id="",
                    status=next_state,
                    spec_digest="",
                    progress_blob_sha256="",
                    tainted=False,
                    turn_count=0,
                    tokens_used=0,
                    started_at=mission.created_at,
                    finished_at=now,
                    updated_at=now,
                )
                return synthetic, updated_mission
            session = SessionRecord.from_row(s_row)
            next_state = resolve_run_transition(mission.status, "RunPaused")

            # Carry forward parent's verified artifact if crashed session had no checkpoint.
            progress_sha = session.progress_blob_sha256
            if not progress_sha and session.parent_session_id:
                parent_row = conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (session.parent_session_id,),
                ).fetchone()
                if parent_row is not None:
                    parent = SessionRecord.from_row(parent_row)
                    parent_progress = self.load_progress(parent)
                    if parent_progress is not None:
                        carried = ProgressArtifact(
                            mission_id=mission_id,
                            session_id=session.session_id,
                            completed_items=parent_progress.completed_items,
                            pending_items=parent_progress.pending_items,
                            verified_facts=parent_progress.verified_facts,
                            open_blockers=(*parent_progress.open_blockers, f"recovered:{reason}"),
                            constraints_digest=mission.constraints.digest(),
                        )
                        ref = self.blob_store.put_json(carried.to_dict())
                        self._record_blob_row(conn, ref, now)
                        progress_sha = ref.sha256

            conn.execute(
                """
                UPDATE sessions
                SET status = ?, progress_blob_sha256 = ?, finished_at = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (next_state.value, progress_sha, now, now, session.session_id),
            )
            conn.execute(
                "UPDATE missions SET status = ?, updated_at = ? WHERE mission_id = ?",
                (next_state.value, now, mission_id),
            )
            self._append_session_event(
                session_id=session.session_id,
                mission_id=mission_id,
                event_type="SessionEnded",
                actor=actor,
                payload={"status": next_state.value, "reason": reason, "recovered": True},
            )
            self._append_mission_event(
                mission_id=mission_id,
                execution_id=session.session_id,
                event_type="MissionPaused",
                actor=actor,
                payload={"session_id": session.session_id, "reason": reason, "recovered": True},
            )
            updated_session = SessionRecord.from_row(
                conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (session.session_id,),
                ).fetchone()
            )
            updated_mission = MissionRecord.from_row(
                conn.execute(
                    "SELECT * FROM missions WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            )
            return updated_session, updated_mission

    def reconcile_orphaned_running_missions(
        self,
        *,
        actor: str = "startup_reconcile",
        reason: str = PauseReason.PROCESS_RESTARTED_WHILE_RUNNING.value,
        exclude_mission_ids: set[str] | frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]]:
        """Recover all crash-orphaned RUNNING missions & sessions back to resumable PAUSED state.

        Must only be called by an instance holding exclusive workspace writer ownership.
        """
        excluded = {str(x) for x in exclude_mission_ids if str(x)}
        reconciled: list[dict[str, Any]] = []
        running_rows = self.store.connection.execute("SELECT mission_id, active_session_id FROM missions WHERE status = 'RUNNING'").fetchall()
        for r in running_rows:
            mid = str(r["mission_id"])
            if mid in excluded:
                continue
            active_sid = str(r["active_session_id"] or "")
            if active_sid:
                try:
                    sess, _m = self.recover_crashed_session(
                        mid,
                        actor=actor,
                        reason=reason,
                        expected_session_id=active_sid,
                    )
                    reconciled.append(
                        {
                            "mission_id": mid,
                            "session_id": sess.session_id,
                            "status": RunState.PAUSED.value,
                            "reason": reason,
                        }
                    )
                    continue
                except HandoffError:
                    pass
            now = utc_now()
            with self.store.transaction() as conn:
                cur = conn.execute(
                    "UPDATE missions SET status = ?, updated_at = ? WHERE mission_id = ? AND status = 'RUNNING'",
                    (RunState.PAUSED.value, now, mid),
                )
                if cur.rowcount == 1:
                    self._append_mission_event(
                        mission_id=mid,
                        execution_id=active_sid or mid,
                        event_type="MissionPaused",
                        actor=actor,
                        payload={"session_id": active_sid, "reason": reason, "recovered": True},
                    )
            if cur.rowcount == 1:
                reconciled.append(
                    {
                        "mission_id": mid,
                        "session_id": active_sid,
                        "status": RunState.PAUSED.value,
                        "reason": reason,
                    }
                )

        now = utc_now()
        with self.store.transaction() as conn:
            stray_sessions = conn.execute(
                """
                SELECT s.session_id, s.mission_id
                FROM sessions s
                JOIN missions m ON m.mission_id = s.mission_id
                WHERE s.status = 'RUNNING' AND m.status != 'RUNNING'
                """
            ).fetchall()
            for sr in stray_sessions:
                sid = str(sr["session_id"])
                mid = str(sr["mission_id"])
                if mid in excluded:
                    continue
                cur = conn.execute(
                    "UPDATE sessions SET status = ?, finished_at = ?, updated_at = ? WHERE session_id = ? AND status = 'RUNNING'",
                    (RunState.PAUSED.value, now, now, sid),
                )
                if cur.rowcount == 1:
                    self._append_session_event(
                        session_id=sid,
                        mission_id=mid,
                        event_type="SessionEnded",
                        actor=actor,
                        payload={"status": RunState.PAUSED.value, "reason": reason, "recovered": True},
                    )
        return reconciled

    def _close_active_running_session_locked(
        self,
        conn: sqlite3.Connection,
        mission: MissionRecord,
        *,
        next_state: RunState,
        actor: str,
        reason: str,
        now: str,
    ) -> None:
        """Close any RUNNING active session while preserving inherited ProgressArtifact."""
        if not mission.active_session_id:
            return
        s_row = conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?",
            (mission.active_session_id,),
        ).fetchone()
        if s_row is None:
            return
        session = SessionRecord.from_row(s_row)
        if session.status is not RunState.RUNNING:
            return
        progress_sha = session.progress_blob_sha256
        if not progress_sha and session.parent_session_id:
            parent_row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session.parent_session_id,),
            ).fetchone()
            if parent_row is not None:
                parent_progress = self.load_progress(SessionRecord.from_row(parent_row))
                if parent_progress is not None:
                    carried = ProgressArtifact(
                        mission_id=mission.mission_id,
                        session_id=session.session_id,
                        completed_items=parent_progress.completed_items,
                        pending_items=parent_progress.pending_items,
                        verified_facts=parent_progress.verified_facts,
                        open_blockers=parent_progress.open_blockers,
                        constraints_digest=mission.constraints.digest(),
                    )
                    ref = self.blob_store.put_json(carried.to_dict())
                    self._record_blob_row(conn, ref, now)
                    progress_sha = ref.sha256
        conn.execute(
            """
            UPDATE sessions
            SET status = ?, progress_blob_sha256 = ?, finished_at = ?, updated_at = ?
            WHERE session_id = ?
            """,
            (next_state.value, progress_sha, now, now, session.session_id),
        )
        self._append_session_event(
            session_id=session.session_id,
            mission_id=mission.mission_id,
            event_type="SessionEnded",
            actor=actor,
            payload={"status": next_state.value, "reason": reason[:240]},
        )

    def _transition_mission(
        self,
        mission_id: str,
        *,
        transition_event: str,
        event_type: str,
        actor: str,
        reason: str,
        close_session: bool,
    ) -> MissionRecord:
        now = utc_now()
        with self.store.transaction() as conn:
            m_row = conn.execute("SELECT * FROM missions WHERE mission_id = ?", (mission_id,)).fetchone()
            if m_row is None:
                raise HandoffError(f"unknown mission_id: {mission_id!r}")
            mission = MissionRecord.from_row(m_row)
            next_state = resolve_run_transition(mission.status, transition_event)
            if close_session:
                self._close_active_running_session_locked(conn, mission, next_state=next_state, actor=actor, reason=reason, now=now)
            conn.execute(
                "UPDATE missions SET status = ?, updated_at = ? WHERE mission_id = ?",
                (next_state.value, now, mission_id),
            )
            self._append_mission_event(
                mission_id=mission_id,
                execution_id=mission.active_session_id or mission_id,
                event_type=event_type,
                actor=actor,
                payload={"reason": reason[:240]},
            )
            return MissionRecord.from_row(conn.execute("SELECT * FROM missions WHERE mission_id = ?", (mission_id,)).fetchone())

    def pause_mission(self, mission_id: str, *, actor: str = "user", reason: str = "paused_by_user") -> MissionRecord:
        return self._transition_mission(
            mission_id,
            transition_event="RunPaused",
            event_type="MissionPaused",
            actor=actor,
            reason=reason,
            close_session=True,
        )

    def cancel_mission(self, mission_id: str, *, actor: str = "user", reason: str = "cancelled_by_user") -> MissionRecord:
        return self._transition_mission(
            mission_id,
            transition_event="RunCancelled",
            event_type="MissionCancelled",
            actor=actor,
            reason=reason,
            close_session=True,
        )

    def reopen_mission(self, mission_id: str, *, actor: str = "user", reason: str = "user_followup") -> MissionRecord:
        """Reopen a COMPLETED or FAILED conversation thread into PAUSED for follow-up/retry."""
        return self._transition_mission(
            mission_id,
            transition_event="MissionReopened",
            event_type="MissionReopened",
            actor=actor,
            reason=reason,
            close_session=False,
        )

    def steer_mission(
        self,
        mission_id: str,
        *,
        actor: str,
        instruction: str,
        updated_constraints: MissionConstraints | None = None,
    ) -> tuple[MissionRecord, SteeringDirective]:
        """Apply Live Steering: append an immutable steering version without mutating old events."""
        clean_actor = actor.strip()
        clean_instruction = instruction.strip()
        if not clean_actor:
            raise HandoffError("steering actor must be non-empty")
        if not clean_instruction:
            raise HandoffError("steering instruction must be non-empty")

        now = utc_now()
        with self.store.transaction() as conn:
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            if m_row is None:
                raise HandoffError(f"unknown mission_id: {mission_id!r}")
            mission = MissionRecord.from_row(m_row)
            if mission.status in RUN_TERMINAL:
                raise HandoffError(f"cannot steer terminal mission {mission_id!r} (status={mission.status.value})")

            prev_digest = mission.constraints.digest()
            next_constraints = updated_constraints or mission.constraints
            new_digest = next_constraints.digest()
            next_version = mission.constraints_version + 1
            directive = SteeringDirective(
                steering_id=new_id("steer"),
                mission_id=mission_id,
                version=next_version,
                actor=clean_actor,
                instruction=clean_instruction[:1000],
                previous_constraints_digest=prev_digest,
                new_constraints_digest=new_digest,
                created_at=now,
            )
            new_history = (*mission.steering_history, directive)
            envelope = _encode_constraints_envelope(
                version=next_version,
                constraints=next_constraints,
                steering=new_history,
                taint_cleared_at_session=mission.taint_cleared_at_session,
            )
            conn.execute(
                """
                UPDATE missions
                SET constraints_json = ?, daily_token_limit = ?, updated_at = ?
                WHERE mission_id = ?
                """,
                (envelope, next_constraints.max_daily_tokens, now, mission_id),
            )
            self._append_mission_event(
                mission_id=mission_id,
                execution_id=mission.active_session_id or mission_id,
                event_type="MissionSteered",
                actor=clean_actor,
                payload=directive.to_dict(),
            )
            updated = MissionRecord.from_row(
                conn.execute(
                    "SELECT * FROM missions WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            )
            return updated, directive

    def clear_taint(
        self,
        mission_id: str,
        *,
        actor: str,
        reason: str = "human_reviewed_tainted_context",
    ) -> MissionRecord:
        """Explicitly clear inherited taint on a mission after human security review."""
        clean_actor = actor.strip()
        if not clean_actor or clean_actor == "harness":
            raise HandoffError("clear_taint requires an explicit non-harness human actor")
        now = utc_now()
        with self.store.transaction() as conn:
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            if m_row is None:
                raise HandoffError(f"unknown mission_id: {mission_id!r}")
            mission = MissionRecord.from_row(m_row)
            envelope = _encode_constraints_envelope(
                version=mission.constraints_version,
                constraints=mission.constraints,
                steering=mission.steering_history,
                taint_cleared_at_session=mission.active_session_id,
            )
            conn.execute(
                "UPDATE missions SET constraints_json = ?, updated_at = ? WHERE mission_id = ?",
                (envelope, now, mission_id),
            )
            self._append_mission_event(
                mission_id=mission_id,
                execution_id=mission.active_session_id or mission_id,
                event_type="AuditNote",
                actor=clean_actor,
                payload={
                    "kind": "taint_cleared",
                    "cleared_session_id": mission.active_session_id,
                    "reason": reason[:240],
                },
            )
            return MissionRecord.from_row(
                conn.execute(
                    "SELECT * FROM missions WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            )

    def resolve_rejected_approval_blocker(
        self,
        mission_id: str,
        *,
        outbox_id: str,
        actor: str = "owner",
        reason: str = "approval_rejected",
        transition_to_paused: bool = False,
    ) -> MissionRecord | None:
        """Clear a rejected outbox blocker from progress and optionally unstick AWAITING_APPROVAL -> PAUSED."""
        now = utc_now()
        clean_actor = str(actor or "owner").strip() or "owner"
        prefix = f"awaiting_approval:{outbox_id}"
        with self.store.transaction() as conn:
            m_row = conn.execute(
                "SELECT * FROM missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
            if m_row is None:
                return None
            mission = MissionRecord.from_row(m_row)

            # 1. Strip the rejected approval blocker from the latest session's persisted ProgressArtifact.
            s_row = None
            if mission.active_session_id:
                s_row = conn.execute(
                    "SELECT * FROM sessions WHERE session_id = ?",
                    (mission.active_session_id,),
                ).fetchone()
            if s_row is None:
                s_row = conn.execute(
                    "SELECT * FROM sessions WHERE mission_id = ? ORDER BY rowid DESC LIMIT 1",
                    (mission_id,),
                ).fetchone()
            if s_row is not None:
                sess = SessionRecord.from_row(s_row)
                prog = self._load_last_valid_progress(conn, sess, expected_mission_id=mission_id)
                if prog is not None and any(b == prefix or b.startswith(f"{prefix}:") for b in prog.open_blockers):
                    new_blockers = tuple(b for b in prog.open_blockers if b != prefix and not b.startswith(f"{prefix}:"))
                    updated_prog = ProgressArtifact(
                        mission_id=prog.mission_id,
                        session_id=sess.session_id,
                        completed_items=prog.completed_items,
                        pending_items=prog.pending_items,
                        verified_facts=prog.verified_facts,
                        open_blockers=new_blockers,
                        constraints_digest=mission.constraints.digest(),
                    )
                    ref = self.blob_store.put_json(updated_prog.to_dict())
                    self._record_blob_row(conn, ref, now)
                    conn.execute(
                        "UPDATE sessions SET progress_blob_sha256 = ?, updated_at = ? WHERE session_id = ?",
                        (ref.sha256, now, sess.session_id),
                    )
                    self._append_session_event(
                        session_id=sess.session_id,
                        mission_id=mission_id,
                        event_type="SessionHandoffRecorded",
                        actor=clean_actor,
                        payload={
                            "progress_blob_sha256": ref.sha256,
                            "cleared_blocker": prefix,
                            "reason": reason[:240],
                        },
                    )

            # 2. If no other approvals remain pending, transition AWAITING_APPROVAL -[RunPaused]-> PAUSED via FSM.
            if transition_to_paused and mission.status is RunState.AWAITING_APPROVAL:
                next_state = resolve_run_transition(mission.status, "RunPaused")
                conn.execute(
                    "UPDATE missions SET status = ?, updated_at = ? WHERE mission_id = ?",
                    (next_state.value, now, mission_id),
                )
                if s_row is not None and str(s_row["status"]) == RunState.AWAITING_APPROVAL.value:
                    conn.execute(
                        "UPDATE sessions SET status = ?, finished_at = COALESCE(NULLIF(finished_at, ''), ?), updated_at = ? WHERE session_id = ?",
                        (next_state.value, now, now, str(s_row["session_id"])),
                    )
                self._append_mission_event(
                    mission_id=mission_id,
                    execution_id=mission.active_session_id or mission_id,
                    event_type="MissionPaused",
                    actor=clean_actor,
                    payload={
                        "reason": reason[:240],
                        "from_status": RunState.AWAITING_APPROVAL.value,
                        "rejected_outbox_id": outbox_id,
                    },
                )
            return MissionRecord.from_row(
                conn.execute(
                    "SELECT * FROM missions WHERE mission_id = ?",
                    (mission_id,),
                ).fetchone()
            )
