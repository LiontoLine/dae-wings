"""Core domain-adjacent contracts for the Dots Personal Agent / Harness layer.

All contracts are immutable, canonically hashable, and independent of I/O so
policy decisions, outbox idempotency keys, and multi-session handoffs remain
deterministic and auditable.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any

from daedalus.domain.canonical import digest_of
from daedalus.domain.ids import utc_now


class WorkspaceKind(StrEnum):
    """Execution environment kind for a personal agent mission."""

    LOCAL_DIR = "local_dir"
    GIT_REPO = "git_repo"
    EPHEMERAL = "ephemeral"


class ActionRiskLevel(StrEnum):
    """Four-tier action risk classification governing pre-action admission.

    - L0 READ_ONLY: autonomous read/query with zero state mutation.
    - L1 REVERSIBLE_LOCAL: autonomous write inside the workspace after taking an undo snapshot.
    - L2 EXTERNAL_MUTATING: requires pre-action policy, egress allowlist, and idempotent outbox.
    - L3 PRIVILEGED_IRREVERSIBLE: mandatory freeze (`AWAITING_APPROVAL`) + signed owner approval.
    """

    READ_ONLY = "read_only"
    REVERSIBLE_LOCAL = "reversible_local"
    EXTERNAL_MUTATING = "external_mutating"
    PRIVILEGED_IRREVERSIBLE = "privileged_irreversible"

    @property
    def rank(self) -> int:
        return _RISK_ORDER[self]

    @property
    def requires_outbox(self) -> bool:
        return self in {ActionRiskLevel.EXTERNAL_MUTATING, ActionRiskLevel.PRIVILEGED_IRREVERSIBLE}

    @property
    def requires_human_approval_when_tainted(self) -> bool:
        return self in {ActionRiskLevel.EXTERNAL_MUTATING, ActionRiskLevel.PRIVILEGED_IRREVERSIBLE}


_RISK_ORDER: dict[ActionRiskLevel, int] = {
    ActionRiskLevel.READ_ONLY: 0,
    ActionRiskLevel.REVERSIBLE_LOCAL: 1,
    ActionRiskLevel.EXTERNAL_MUTATING: 2,
    ActionRiskLevel.PRIVILEGED_IRREVERSIBLE: 3,
}


class OutboxStatus(StrEnum):
    PENDING = "PENDING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTED = "EXECUTED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"


class MemoryLayer(StrEnum):
    WORKING = "working"
    EPISODIC = "episodic"
    SEMANTIC = "semantic"
    PROCEDURAL = "procedural"


class TriggerKind(StrEnum):
    CRON = "cron"
    INTERVAL = "interval"
    WEBHOOK = "webhook"
    FILE_WATCH = "file_watch"


class PauseReason(StrEnum):
    """Canonical pause/stop reasons shared across AgentLoop, MissionManager, and TriggerDaemon."""

    # Auto-resumable operational pauses (scheduled triggers MAY resume on next allowed slot)
    TOKEN_BUDGET_EXCEEDED = "token_budget_exceeded"
    DAILY_BUDGET_EXCEEDED = "daily_budget_exceeded"
    BUDGET_EXHAUSTED = "budget_exhausted"
    WALL_CLOCK_EXCEEDED = "wall_clock_exceeded"
    MAX_TURNS_REACHED = "max_turns_reached"
    PERIODIC_HANDOFF = "periodic_handoff"
    SESSION_HANDOFF = "session_handoff"
    ERROR_RECOVERY = "error_recovery"
    PROCESS_INTERRUPTED = "process_interrupted"
    PROCESS_RESTARTED_WHILE_RUNNING = "process_restarted_while_running"

    # Explicit human or integrity holds (scheduled triggers MUST NOT auto-resume)
    PAUSED_BY_USER = "paused_by_user"
    PAUSED_BY_OWNER = "paused_by_owner"
    DRIFT_DETECTED = "DRIFT_DETECTED"


AUTO_RESUMABLE_PAUSE_REASONS: frozenset[str] = frozenset(
    {
        PauseReason.TOKEN_BUDGET_EXCEEDED.value,
        PauseReason.DAILY_BUDGET_EXCEEDED.value,
        PauseReason.BUDGET_EXHAUSTED.value,
        PauseReason.WALL_CLOCK_EXCEEDED.value,
        PauseReason.MAX_TURNS_REACHED.value,
        PauseReason.PERIODIC_HANDOFF.value,
        PauseReason.SESSION_HANDOFF.value,
        PauseReason.ERROR_RECOVERY.value,
        PauseReason.PROCESS_INTERRUPTED.value,
        PauseReason.PROCESS_RESTARTED_WHILE_RUNNING.value,
        # Legacy aliases kept for backward compatibility across upgraded DBs
        "done",
        "cycle_complete",
        "handoff",
        "turn_limit",
        "max_tokens_reached",
        "max_wall_sec_reached",
    }
)


def classify_pause_block_reason(
    actor: str,
    reason: str,
    payload: dict[str, Any] | None = None,
) -> str:
    """Return block code (`''` if auto-resumable, else `'mission_paused_drift'` / `'mission_paused_by_user'`)."""
    actor_l = str(actor or "").strip().lower()
    reason_l = str(reason or "").strip().lower()
    data = payload if isinstance(payload, dict) else {}

    if actor_l == "periodic_verifier" or "drift" in reason_l:
        return "mission_paused_drift"

    # Crash / transient-error recovery pauses allow scheduler backoff to govern retry.
    if (
        data.get("recovered") is True
        or actor_l in {"runtime_error_recovery", "recovery"}
        or actor_l.startswith("startup_reconcile:")
        or reason_l.startswith("session_error:")
    ):
        return ""

    if reason_l in AUTO_RESUMABLE_PAUSE_REASONS and actor_l not in {
        "user",
        "owner",
        "periodic_verifier",
    }:
        return ""

    if actor_l in {"harness", "agent_loop"} and (
        not reason_l
        or reason_l in AUTO_RESUMABLE_PAUSE_REASONS
        or reason_l.startswith(("budget_", "token_budget_", "wall_clock_", "turn_", "handoff"))
    ):
        return ""

    return "mission_paused_by_user"


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Declarative metadata for one registered harness tool or MCP capability."""

    name: str
    description: str
    risk_level: ActionRiskLevel
    input_schema: dict[str, Any] = field(default_factory=dict)
    produces_tainted_output: bool = False
    requires_network: bool = False
    max_output_chars: int = 8000

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "risk_level": self.risk_level.value,
            "input_schema": dict(self.input_schema),
            "produces_tainted_output": self.produces_tainted_output,
            "requires_network": self.requires_network,
            "max_output_chars": self.max_output_chars,
        }


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A single requested invocation emitted by the untrusted model plane."""

    call_id: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    idempotency_key: str = ""

    def args_digest(self) -> str:
        return digest_of(self.arguments)

    def resolved_idempotency_key(self, *, session_id: str, turn: int) -> str:
        if self.idempotency_key:
            return self.idempotency_key
        return digest_of(
            {
                "session_id": session_id,
                "turn": turn,
                "tool_name": self.tool_name,
                "args_digest": self.args_digest(),
            }
        )


@dataclass(frozen=True, slots=True)
class ToolResult:
    """Bounded, provenance-carrying outcome of one tool invocation."""

    call_id: str
    tool_name: str
    ok: bool
    output: str = ""
    error: str = ""
    tainted: bool = False
    blob_sha256: str = ""
    snapshot_id: str = ""
    truncated: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "ok": self.ok,
            "output": self.output,
            "error": self.error,
            "tainted": self.tainted,
            "blob_sha256": self.blob_sha256,
            "snapshot_id": self.snapshot_id,
            "truncated": self.truncated,
            "extra": dict(self.extra),
        }


@dataclass(frozen=True, slots=True)
class MissionConstraints:
    """Frozen safety and resource envelope for a standing personal agent mission."""

    allowed_tools: tuple[str, ...] = ()
    allowed_egress_domains: tuple[str, ...] = ()
    allowed_egress_methods: tuple[str, ...] = ("GET",)
    writable_paths: tuple[str, ...] = ()
    auto_approve_external_writes: bool = False
    max_turns_per_session: int = 24
    max_tokens_per_session: int = 60_000
    max_daily_tokens: int = 200_000

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_tools": list(self.allowed_tools),
            "allowed_egress_domains": list(self.allowed_egress_domains),
            "allowed_egress_methods": list(self.allowed_egress_methods),
            "writable_paths": list(self.writable_paths),
            "auto_approve_external_writes": self.auto_approve_external_writes,
            "max_turns_per_session": self.max_turns_per_session,
            "max_tokens_per_session": self.max_tokens_per_session,
            "max_daily_tokens": self.max_daily_tokens,
        }

    def digest(self) -> str:
        return digest_of(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MissionConstraints:
        return cls(
            allowed_tools=tuple(str(x) for x in data.get("allowed_tools", ())),
            allowed_egress_domains=tuple(str(x) for x in data.get("allowed_egress_domains", ())),
            allowed_egress_methods=tuple(str(x) for x in data.get("allowed_egress_methods", ("GET",))),
            writable_paths=tuple(str(x) for x in data.get("writable_paths", ())),
            auto_approve_external_writes=bool(data.get("auto_approve_external_writes", False)),
            max_turns_per_session=max(1, int(data.get("max_turns_per_session", 24))),
            max_tokens_per_session=max(1, int(data.get("max_tokens_per_session", 60_000))),
            max_daily_tokens=max(0, int(data.get("max_daily_tokens", 200_000))),
        )


@dataclass(frozen=True, slots=True)
class ProgressArtifact:
    """Deterministic artifact passed across sessions to prevent long-task drift."""

    mission_id: str
    session_id: str
    completed_items: tuple[str, ...] = ()
    pending_items: tuple[str, ...] = ()
    verified_facts: tuple[str, ...] = ()
    open_blockers: tuple[str, ...] = ()
    constraints_digest: str = ""
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "session_id": self.session_id,
            "completed_items": list(self.completed_items),
            "pending_items": list(self.pending_items),
            "verified_facts": list(self.verified_facts),
            "open_blockers": list(self.open_blockers),
            "constraints_digest": self.constraints_digest,
            "created_at": self.created_at,
        }

    def digest(self) -> str:
        return digest_of(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProgressArtifact:
        return cls(
            mission_id=str(data["mission_id"]),
            session_id=str(data["session_id"]),
            completed_items=tuple(str(x) for x in data.get("completed_items", ())),
            pending_items=tuple(str(x) for x in data.get("pending_items", ())),
            verified_facts=tuple(str(x) for x in data.get("verified_facts", ())),
            open_blockers=tuple(str(x) for x in data.get("open_blockers", ())),
            constraints_digest=str(data.get("constraints_digest", "")),
            created_at=str(data.get("created_at") or utc_now()),
        )


def json_loads_safe(raw: Any, default: Any) -> Any:
    """Parse JSON safely, returning a shallow copy of `default` on invalid/empty input."""
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if type(default) in (dict, list) and not isinstance(parsed, type(default)):
                return default.copy()
            return parsed
        except ValueError:
            pass
    return default.copy() if isinstance(default, (dict, list)) else default


def parse_iso_utc(raw: str) -> datetime | None:
    """Parse an ISO-8601 timestamp into UTC-aware `datetime` (None if invalid)."""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


def record_to_dict(obj: Any) -> dict[str, Any]:
    """Serialize a dataclass contract row uniformly (`Enum -> .value`, `tuple -> list`)."""
    out: dict[str, Any] = {}
    for f in fields(obj):
        v = getattr(obj, f.name)
        if isinstance(v, Enum):
            v = v.value
        elif isinstance(v, tuple):
            v = [x.value if isinstance(x, Enum) else x for x in v]
        out[f.name] = v
    return out
