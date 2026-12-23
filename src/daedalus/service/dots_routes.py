"""Thin FastAPI JSON + SSE router for the Dots Personal Agent / Harness workbench."""

from __future__ import annotations

import asyncio
import functools
import json
from collections.abc import AsyncIterator, Callable
from typing import Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from daedalus.application.identity import IdentityRequired
from daedalus.domain.fsm import RUN_TERMINAL
from daedalus.domain.identity import IdentityError
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import BoundaryViolation, DaedalusError, IllegalTransition
from daedalus.harness.contracts import MemoryLayer, MissionConstraints, TriggerKind, WorkspaceKind
from daedalus.harness.evidence import (
    _RICH_SOURCE_SUFFIXES,
    MAX_SOURCE_UPLOAD_BYTES,
    SourceEvidenceError,
    SourceIndex,
    audit_draft_evidence,
    export_draft_deliverable,
    extract_source_snippet,
    read_utf8_exact,
    sha256_text,
)
from daedalus.harness.handoff import DailyBudgetExhausted, HandoffDriftError, HandoffError
from daedalus.harness.mcp_hub import McpHubError
from daedalus.harness.memory import MemoryError as HarnessMemoryError
from daedalus.harness.memory import MemoryPoisoningBlocked
from daedalus.harness.mobile_bridge import MobileBridgeError, MobileConflictError, MobileNotFoundError
from daedalus.harness.outbox import OutboxError
from daedalus.harness.proactive_actions import ProactiveActionError
from daedalus.harness.radar import RadarError, RadarNotFoundError
from daedalus.harness.recipes import RecipeError, RecipeNotFoundError
from daedalus.harness.runtime import (
    DotsApprovalNotFound,
    DotsFileNotFound,
    DotsMissionNotFound,
    DotsRuntime,
    DotsRuntimeError,
)
from daedalus.harness.triggers import TASK_PLAN_TEMPLATES, TriggerError
from daedalus.security.connectors import ConnectorError, ConnectorScopeDenied
from daedalus.security.outbound import SecretInPayload
from daedalus.service._pydantic_compat import list_field


class ConstraintsPayload(BaseModel):
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_egress_domains: list[str] = Field(default_factory=list)
    allowed_egress_methods: list[str] = Field(default_factory=lambda: ["GET"])
    writable_paths: list[str] = Field(default_factory=list)
    auto_approve_external_writes: bool = False
    max_turns_per_session: int = Field(default=24, ge=1, le=200)
    max_tokens_per_session: int = Field(default=60_000, ge=100, le=2_000_000)
    max_daily_tokens: int = Field(default=200_000, ge=0, le=10_000_000)

    def to_contract(self) -> MissionConstraints:
        return MissionConstraints(
            allowed_tools=tuple(self.allowed_tools),
            allowed_egress_domains=tuple(self.allowed_egress_domains),
            allowed_egress_methods=tuple(self.allowed_egress_methods or ["GET"]),
            writable_paths=tuple(self.writable_paths),
            auto_approve_external_writes=self.auto_approve_external_writes,
            max_turns_per_session=self.max_turns_per_session,
            max_tokens_per_session=self.max_tokens_per_session,
            max_daily_tokens=self.max_daily_tokens,
        )


class CreateMissionRequest(BaseModel):
    objective: str = Field(min_length=1, max_length=4000)
    title: str = Field(default="", max_length=160)
    workspace_root: str = Field(default="", max_length=512)
    workspace_kind: WorkspaceKind = WorkspaceKind.LOCAL_DIR
    constraints: ConstraintsPayload | None = None
    actor: str = Field(default="user", min_length=1, max_length=80)


class ChatRequest(BaseModel):
    message: str = Field(default="", max_length=8000)
    user_text: str | None = Field(default=None, max_length=8000)
    attached_sources: list[str] = list_field(default_factory=list, max_items=32)
    wait: bool = False
    actor: str = Field(default="user", min_length=1, max_length=80)
    thinking_effort: Literal["low", "medium", "high"] = "medium"
    role_preset: Literal["general", "report", "notes", "coder"] = "general"
    enabled_capabilities: list[str] | None = None
    record_memory: bool | None = None
    save_preference: bool = False
    preference_rule: str = Field(default="", max_length=600)


class SourceFileUpload(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    content: str = Field(default="")
    content_base64: str = Field(default="")


class IngestSourcesRequest(BaseModel):
    files: list[SourceFileUpload] = list_field(min_items=1, max_items=20)
    actor: str = Field(default="user", min_length=1, max_length=80)


class SandboxArenaRunRequest(BaseModel):
    scenario_ids: list[str] = list_field(default_factory=list, max_items=10)


class SandboxResetRequest(BaseModel):
    actor: str = Field(default="owner", min_length=1, max_length=80)


class PersonaUpsertRequest(BaseModel):
    persona_id: str = Field(min_length=1, max_length=48)
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=400)
    system_guidance: str = Field(default="", max_length=2000)
    default_effort: Literal["low", "medium", "high"] = "medium"
    icon: str = Field(default="spark", max_length=48)


class CaptureClipRequest(BaseModel):
    url: str = Field(default="", max_length=1000)
    title: str = Field(default="", max_length=200)
    content: str = Field(default="", max_length=500_000)
    mission_id: str = Field(default="", max_length=120)
    tags: list[str] = list_field(default_factory=list, max_items=12)
    actor: str = Field(default="bookmarklet", min_length=1, max_length=80)


class InboxScanRequest(BaseModel):
    mission_id: str = Field(default="", max_length=120)
    actor: str = Field(default="inbox_scanner", min_length=1, max_length=80)


class ExportDeliverableRequest(BaseModel):
    path: str = Field(min_length=1, max_length=512)
    format: Literal["html", "md", "docx", "xlsx", "ics", "zip"]
    strip_citations: bool = False


class RedTeamReviewRequest(BaseModel):
    draft_path: str = Field(min_length=1, max_length=512)
    focus: Literal["all", "evidence", "logic", "risk"] = "all"
    max_tokens: int = Field(default=8000, ge=256, le=16_000)


class RedTeamPatchItem(BaseModel):
    finding_id: str = Field(default="", max_length=64)
    target_text: str = Field(min_length=1, max_length=20_000)
    replacement_text: str = Field(default="", max_length=20_000)


class RedTeamApplyRequest(BaseModel):
    draft_path: str = Field(min_length=1, max_length=512)
    expected_draft_sha256: str = Field(min_length=6, max_length=64)
    patches: list[RedTeamPatchItem] = list_field(min_items=1, max_items=50)
    actor: str = Field(default="owner", min_length=1, max_length=80)


class SteerRequest(BaseModel):
    instruction: str = Field(min_length=1, max_length=1000)
    actor: str = Field(default="owner", min_length=1, max_length=80)
    updated_constraints: ConstraintsPayload | None = None


class LifecycleActionRequest(BaseModel):
    actor: str = Field(default="owner", min_length=1, max_length=80)
    reason: str = Field(default="operator_requested", max_length=240)


class ResumeMissionRequest(BaseModel):
    actor: str = Field(default="owner", min_length=1, max_length=80)
    reason: str = Field(default="operator_resumed", max_length=240)
    instruction: str = Field(default="", max_length=4000)
    wait: bool = False


class ApproveOutboxRequest(BaseModel):
    approved_by: str = Field(min_length=1, max_length=80)
    signature: str = Field(default="", max_length=256)
    expected_args_digest: str = Field(default="", max_length=128)
    auto_resume: bool = True
    wait: bool = False
    confirm_restored: bool = False


class RejectOutboxRequest(BaseModel):
    rejected_by: str = Field(min_length=1, max_length=80)
    reason: str = Field(default="rejected_by_operator", max_length=240)


class SaveMemoryRequest(BaseModel):
    layer: MemoryLayer = MemoryLayer.SEMANTIC
    content: str = Field(min_length=1, max_length=16_000)
    scope: str = Field(default="global", max_length=120)
    memory_key: str = Field(default="", max_length=120)
    importance: float | None = Field(default=None, ge=0.0, le=1.0)
    pinned: bool = False
    confirmed_by: str = Field(default="", max_length=80)
    tainted: bool = False
    source_ref: str = Field(default="console", max_length=240)


class ConfirmMemoryRequest(BaseModel):
    confirmed_by: str = Field(min_length=1, max_length=80)
    pin: bool | None = None
    promote_layer: MemoryLayer | None = None
    importance: float | None = Field(default=None, ge=0.0, le=1.0)


class EvolveMemoryRequest(BaseModel):
    new_content: str = Field(min_length=1, max_length=16_000)
    actor: str = Field(default="owner", min_length=1, max_length=80)
    confirmed_by: str = Field(default="", max_length=80)
    source_ref: str = Field(default="console_evolve", max_length=240)


class PruneMemoriesRequest(BaseModel):
    threshold: float = Field(default=0.15, ge=0.0, le=1.0)
    dry_run: bool = True
    scopes: list[str] = Field(default_factory=list)
    actor: str = Field(default="owner", min_length=1, max_length=80)


class CreateTriggerRequest(BaseModel):
    mission_id: str = Field(default="", max_length=120)
    kind: TriggerKind | None = None
    schedule_or_pattern: str = Field(default="", max_length=512)
    min_interval_sec: int | None = Field(default=None, ge=0, le=86400)
    max_fires_per_day: int | None = Field(default=None, ge=1, le=1000)
    enabled: bool = True
    actor: str = Field(default="owner", min_length=1, max_length=80)
    template_id: str = Field(default="", max_length=48)
    name: str = Field(default="", max_length=100)
    timezone: str = Field(default="", max_length=64)
    task_goal: str = Field(default="", max_length=600)
    data_sources: list[str] = list_field(default_factory=list, max_items=16)
    output_path: str = Field(default="", max_length=240)
    completion_criteria: str = Field(default="", max_length=400)
    notify_mode: str = Field(default="", max_length=24)
    token_budget: int = Field(default=0, ge=0, le=10_000_000)
    require_secret: bool = False


class WebhookFireRequest(BaseModel):
    payload: dict[str, Any] = Field(default_factory=dict)
    dedup_key: str = Field(default="", max_length=128)


class RollbackSnapshotRequest(BaseModel):
    actor: str = Field(default="owner", min_length=1, max_length=80)


class ConnectorUpsertRequest(BaseModel):
    connector_id: str = Field(min_length=1, max_length=40)
    name: str = Field(default="", max_length=80)
    description: str = Field(default="", max_length=240)
    allowed_tools: list[str] = list_field(min_items=1, max_items=32)
    allowed_domains: list[str] = list_field(default_factory=list, max_items=32)
    secret_env: str = Field(default="", max_length=64)
    header_name: str = Field(default="Authorization", max_length=64)
    header_prefix: str = Field(default="Bearer ", max_length=32)
    secret_value: str = Field(default="", max_length=8192)
    persist_secret: bool = True


class McpServerUpsertRequest(BaseModel):
    server_id: str = Field(min_length=1, max_length=40)
    name: str = Field(default="", max_length=80)
    transport: Literal["stdio", "http"]
    command: list[str] = list_field(default_factory=list, max_items=32)
    cwd: str = Field(default="", max_length=512)
    url: str = Field(default="", max_length=512)
    allowed_domains: list[str] = list_field(default_factory=list, max_items=32)
    allow_loopback: bool = False
    connector_id: str = Field(default="", max_length=40)
    secret_env_name: str = Field(default="", max_length=64)
    default_risk: Literal["read_only", "reversible_local", "external_mutating", "privileged_irreversible"] = "external_mutating"
    risk_overrides: dict[str, Literal["read_only", "reversible_local", "external_mutating", "privileged_irreversible"]] = Field(
        default_factory=dict
    )
    tainted_output: bool = True
    enabled: bool = True
    timeout_sec: float = Field(default=15.0, ge=1.0, le=120.0)


class McpServerToggleRequest(BaseModel):
    enabled: bool


class RecipeStepPayload(BaseModel):
    step_id: str = Field(default="", max_length=48)
    title: str = Field(min_length=1, max_length=100)
    instruction: str = Field(min_length=1, max_length=800)
    expected_output: str = Field(default="", max_length=240)
    requires_approval: bool = False


class RecipeUpsertRequest(BaseModel):
    recipe_id: str = Field(default="", max_length=48)
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=400)
    category: str = Field(default="custom", max_length=32)
    steps: list[RecipeStepPayload] = list_field(min_items=1, max_items=12)
    data_sources: list[str] = list_field(default_factory=list, max_items=16)
    enabled_capabilities: list[str] = list_field(default_factory=lambda: ["files_read", "files_write", "memory"], max_items=12)
    role_preset: str = Field(default="general", max_length=24)
    thinking_effort: str = Field(default="medium", max_length=16)
    output_path: str = Field(default="", max_length=240)
    completion_criteria: str = Field(default="", max_length=500)
    schedule_kind: str = Field(default="", max_length=24)
    schedule_spec: str = Field(default="", max_length=240)
    token_budget: int = Field(default=40_000, ge=4000, le=200_000)


class RecipeRunRequest(BaseModel):
    mission_id: str = Field(default="", max_length=120)
    workspace_root: str = Field(default="", max_length=512)
    extra_input: str = Field(default="", max_length=4000)
    wait: bool = False
    actor: str = Field(default="owner", min_length=1, max_length=80)


class RecipeScheduleRequest(BaseModel):
    mission_id: str = Field(default="auto", max_length=120)
    kind: TriggerKind | None = None
    schedule_or_pattern: str = Field(default="", max_length=240)
    max_fires_per_day: int = Field(default=8, ge=1, le=500)
    timezone: str = Field(default="", max_length=64)
    require_secret: bool = False
    actor: str = Field(default="owner", min_length=1, max_length=80)


class StaleCitationSyncRequest(BaseModel):
    draft_path: str = Field(min_length=1, max_length=512)
    source_path: str = Field(min_length=1, max_length=512)
    heading: str = Field(default="", max_length=200)
    expected_hash: str = Field(default="", max_length=64)
    wait: bool = False
    actor: str = Field(default="owner", min_length=1, max_length=80)


class KillSwitchRequest(BaseModel):
    active: bool
    actor: str = Field(default="owner", min_length=1, max_length=80)
    reason: str = Field(default="operator_requested", max_length=240)


class ToggleTriggerRequest(BaseModel):
    enabled: bool


class VerifyMissionRequest(BaseModel):
    expected_files: list[str] = Field(default_factory=list)
    auto_pause_on_drift: bool = True
    actor: str = Field(default="periodic_verifier", min_length=1, max_length=80)


class RadarSourceCreateRequest(BaseModel):
    kind: Literal["git_repo", "agent_dir", "custom_feed"]
    label: str = Field(default="", max_length=80)
    path: str = Field(default="", max_length=512)
    agent_type: str = Field(default="auto", max_length=40)
    fetch_remote: bool = False
    enabled: bool = True


class RadarSourceToggleRequest(BaseModel):
    enabled: bool | None = None
    fetch_remote: bool | None = None
    label: str | None = Field(default=None, max_length=80)


class RadarScanRequest(BaseModel):
    fetch_remote: bool = False
    lookback_days: int = Field(default=7, ge=1, le=30)


class RadarDiscoverRequest(BaseModel):
    auto_add: bool = False


class RadarIngestRequest(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    summary: str = Field(default="", max_length=400)
    status: Literal["running", "completed", "pending_sync", "attention"] = "completed"
    outcome: str = Field(default="", max_length=240)
    deliverables: list[str] = list_field(default_factory=list, max_items=12)
    source_kind: Literal["local_git", "remote_git", "local_agent", "dots_mission"] = "local_agent"
    source_label: str = Field(default="本机上报", max_length=80)
    ref_id: str = Field(default="", max_length=120)
    workspace_path: str = Field(default="", max_length=512)
    day: str = Field(default="", max_length=32)


class RadarDismissRequest(BaseModel):
    dismissed: bool = True


class MobilePairDeviceRequest(BaseModel):
    name: str = Field(default="Android 手机", max_length=60)
    platform: str = Field(default="android", max_length=24)
    capabilities: list[str] = Field(default_factory=lambda: ["share", "notifications", "bubble", "accessibility"])
    ttl_days: int | None = Field(default=None, ge=1, le=365)
    expires_in_sec: int | None = Field(default=None, ge=1, le=31_536_000)


class MobileRotateDeviceRequest(BaseModel):
    ttl_days: int | None = Field(default=None, ge=1, le=365)
    expires_in_sec: int | None = Field(default=None, ge=1, le=31_536_000)


class MobileShareRequest(BaseModel):
    title: str = Field(default="", max_length=200)
    text: str = Field(default="", max_length=32_000)
    url: str = Field(default="", max_length=1000)
    filename: str = Field(default="", max_length=160)
    content_base64: str = Field(default="", max_length=720_000)
    source_app: str = Field(default="Android", max_length=60)
    auto_chat: bool = True
    mission_id: str = Field(default="", max_length=120)
    actor: str = Field(default="mobile", max_length=60)
    client_share_id: str = Field(default="", max_length=120)


class MobileNotificationRequest(BaseModel):
    device_id: str = Field(default="", max_length=64)
    app_package: str = Field(min_length=1, max_length=120)
    app_label: str = Field(default="", max_length=48)
    title: str = Field(default="", max_length=160)
    body: str = Field(default="", max_length=400)
    posted_at: str = Field(default="", max_length=48)


class MobileActionCreateRequest(BaseModel):
    device_id: str = Field(default="android-default", max_length=64)
    target_app: str = Field(min_length=1, max_length=80)
    action_kind: Literal["open_app", "share_text", "tap_text", "input_text", "scroll", "global_back", "read_screen_summary"]
    payload: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=200)


class MobileActionApproveRequest(BaseModel):
    approved_by: str = Field(default="owner", min_length=1, max_length=60)
    signature: str = Field(default="", max_length=256)


class MobileActionRejectRequest(BaseModel):
    rejected_by: str = Field(default="owner", min_length=1, max_length=60)
    reason: str = Field(default="rejected_by_owner", max_length=160)


class MobileActionResultRequest(BaseModel):
    ok: bool = True
    result_summary: str = Field(default="", max_length=600)
    error: str = Field(default="", max_length=400)
    claim_token: str = Field(default="", max_length=80)
    device_id: str = Field(default="", max_length=64)
    attempt_id: str = Field(default="", max_length=96)


class MobileActionClaimRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=64)
    limit: int = Field(default=5, ge=1, le=20)
    lease_sec: int = Field(default=90, ge=10, le=600)


class MobileActionReconcileRequest(BaseModel):
    outcome: Literal["EXECUTED", "FAILED", "REAPPROVE"]
    actor: str = Field(default="owner", min_length=1, max_length=60)
    note: str = Field(default="", max_length=200)
    expected_claim_token: str = Field(default="", max_length=80)
    signature: str = Field(default="", max_length=256)


class ProactiveActionAcceptRequest(BaseModel):
    action_type: Literal["create_reminder", "create_checklist", "recall_shares", "confirm_preference"]
    action_key: str = Field(default="", max_length=160)
    payload: dict[str, Any] = Field(default_factory=dict)
    actor: str = Field(default="owner", min_length=1, max_length=60)


class ProactiveActionDismissRequest(BaseModel):
    action_key: str = Field(min_length=1, max_length=160)
    action_type: str = Field(default="", max_length=60)


class CommitmentCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    due_at: str = Field(default="", max_length=64)
    checklist: list[str] = list_field(default_factory=list, max_items=16)
    reminder_at: str = Field(default="", max_length=64)
    source_ref: str = Field(default="", max_length=240)
    source_excerpt: str = Field(default="", max_length=400)
    mission_id: str = Field(default="", max_length=120)


class CommitmentUpdateRequest(BaseModel):
    status: Literal["pending", "completed", "dismissed"] | None = None
    checklist: list[str] | None = list_field(default=None, max_items=16)
    due_at: str | None = Field(default=None, max_length=64)
    reminder_at: str | None = Field(default=None, max_length=64)


_STATUS_BUCKETS: tuple[tuple[int, tuple[type[BaseException], ...]], ...] = (
    (404, (DotsMissionNotFound, DotsApprovalNotFound, DotsFileNotFound, RadarNotFoundError, MobileNotFoundError, RecipeNotFoundError)),
    (403, (IdentityError, IdentityRequired, MemoryPoisoningBlocked, ConnectorScopeDenied)),
    (409, (OutboxError, HandoffDriftError, DailyBudgetExhausted, IllegalTransition, MobileConflictError)),
    (
        422,
        (
            SecretInPayload,
            SourceEvidenceError,
            BoundaryViolation,
            HarnessMemoryError,
            HandoffError,
            ProactiveActionError,
            RadarError,
            MobileBridgeError,
            TriggerError,
            ConnectorError,
            McpHubError,
            RecipeError,
            DotsRuntimeError,
            DaedalusError,
            ValueError,
        ),
    ),
)


def _raise_http(error: Exception) -> None:
    for status, exc_types in _STATUS_BUCKETS:
        if isinstance(error, exc_types):
            raise HTTPException(status_code=status, detail=str(error)) from error
    raise error


def _guarded(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except HTTPException:
            raise
        except Exception as error:  # noqa: BLE001
            _raise_http(error)

    return wrapper


def dots_router(state: Any) -> APIRouter:
    """Mount all `/api/dots/*` personal agent REST and SSE routes."""
    router = APIRouter(prefix="/api/dots", tags=["dots"])

    def _dots() -> DotsRuntime:
        return state.dots

    @router.get("/missions")
    def list_missions(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {"missions": _dots().list_missions(limit=limit)}

    @router.post("/missions", status_code=201)
    @_guarded
    def create_mission(body: CreateMissionRequest) -> dict[str, Any]:
        mission = _dots().create_mission(
            objective=body.objective,
            title=body.title,
            workspace_root=body.workspace_root,
            workspace_kind=body.workspace_kind,
            constraints=body.constraints.to_contract() if body.constraints else None,
            actor=body.actor,
        )
        return {"mission": mission.to_dict()}

    @router.get("/missions/{mission_id}")
    @_guarded
    def get_mission(mission_id: str) -> dict[str, Any]:
        return _dots().describe_mission(mission_id)

    @router.get("/missions/{mission_id}/files")
    @_guarded
    def list_mission_files(mission_id: str, max_files: int = Query(default=120, ge=1, le=500)) -> dict[str, Any]:
        return _dots().list_workspace_files(mission_id, max_files=max_files)

    @router.get("/missions/{mission_id}/file")
    @_guarded
    def read_mission_file(mission_id: str, path: str = Query(min_length=1, max_length=512)) -> dict[str, Any]:
        return _dots().read_workspace_file(mission_id, path)

    @router.get("/missions/{mission_id}/snapshots")
    @_guarded
    def list_mission_snapshots(
        mission_id: str,
        path: str = Query(default="", max_length=512),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return _dots().list_mission_snapshots(mission_id, rel_path=path, limit=limit)

    @router.post("/missions/{mission_id}/snapshots/{snapshot_id}/rollback")
    @_guarded
    def rollback_mission_snapshot(
        mission_id: str,
        snapshot_id: str,
        body: RollbackSnapshotRequest | None = None,
    ) -> dict[str, Any]:
        actor = body.actor if body is not None else "owner"
        return _dots().rollback_mission_snapshot(mission_id, snapshot_id, actor=actor)

    @router.get("/missions/{mission_id}/sources")
    @_guarded
    def list_mission_sources(mission_id: str, max_files: int = Query(default=120, ge=1, le=400)) -> dict[str, Any]:
        return _dots().list_sources(mission_id, max_files=max_files)

    @router.post("/missions/{mission_id}/sources", status_code=201)
    @_guarded
    def ingest_mission_sources(mission_id: str, body: IngestSourcesRequest) -> dict[str, Any]:
        from pathlib import Path

        from daedalus.harness.share_service import ingest_source_files_extended

        dots = _dots()
        needs_extended = any(
            bool(f.content_base64.strip())
            or Path(f.name).suffix.lower() in _RICH_SOURCE_SUFFIXES
            or len(f.content.encode("utf-8")) > MAX_SOURCE_UPLOAD_BYTES
            for f in body.files
        )
        if needs_extended:
            return ingest_source_files_extended(
                dots,
                mission_id,
                [
                    {"name": f.name, "content": f.content, "content_base64": f.content_base64}
                    for f in body.files
                ],
                actor=body.actor,
            )
        result = dots.ingest_sources(
            mission_id,
            [{"name": f.name, "content": f.content} for f in body.files],
            actor=body.actor,
        )
        ws_root = dots._mission_workspace_dir(mission_id)
        with SourceIndex(ws_root, blob_store=dots.blob_store) as sidx:
            sidx.sync(include_drafts=False)
        return result

    @router.get("/missions/{mission_id}/source-snippet")
    @_guarded
    def get_mission_source_snippet(
        mission_id: str,
        path: str = Query(min_length=1, max_length=512),
        heading: str = Query(default="", max_length=200),
        expected_hash: str = Query(default="", max_length=64),
    ) -> dict[str, Any]:
        dots = _dots()
        try:
            return dots.get_source_snippet(mission_id, path, heading=heading, expected_hash=expected_hash)
        except SourceEvidenceError:
            ws_root = dots._mission_workspace_dir(mission_id)
            snip = extract_source_snippet(
                ws_root,
                path,
                heading=heading,
                expected_hash=expected_hash,
                blob_store=dots.blob_store,
            )
            return {"mission_id": mission_id, **snip}

    @router.post("/missions/{mission_id}/citations/sync")
    @_guarded
    def sync_mission_stale_citation(mission_id: str, body: StaleCitationSyncRequest) -> JSONResponse:
        res = _dots().sync_stale_citation(
            mission_id,
            draft_path=body.draft_path,
            source_path=body.source_path,
            heading=body.heading,
            expected_hash=body.expected_hash,
            wait=body.wait,
            actor=body.actor,
        )
        return JSONResponse(status_code=200 if body.wait else 202, content=res)

    @router.get("/missions/{mission_id}/blobs/{digest}")
    @_guarded
    def read_mission_blob(
        mission_id: str,
        digest: str,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=128_000, ge=256, le=256_000),
    ) -> dict[str, Any]:
        return _dots().read_authorized_blob(mission_id, digest, offset=offset, limit=limit)

    @router.post("/missions/{mission_id}/chat")
    @_guarded
    def chat_mission(mission_id: str, body: ChatRequest) -> JSONResponse:
        payload = _dots().run_chat(
            mission_id,
            message=body.message,
            user_text=body.user_text,
            attached_sources=body.attached_sources,
            wait=body.wait,
            actor=body.actor,
            thinking_effort=body.thinking_effort,
            role_preset=body.role_preset,
            enabled_capabilities=body.enabled_capabilities,
            record_memory=body.record_memory,
            save_preference=body.save_preference,
            preference_rule=body.preference_rule,
        )
        return JSONResponse(status_code=200 if body.wait else 202, content=payload)

    @router.post("/missions/{mission_id}/steer")
    @_guarded
    def steer_mission(mission_id: str, body: SteerRequest) -> dict[str, Any]:
        return _dots().steer_mission(
            mission_id,
            actor=body.actor,
            instruction=body.instruction,
            updated_constraints=body.updated_constraints.to_contract() if body.updated_constraints else None,
        )

    @router.post("/missions/{mission_id}/pause")
    @_guarded
    def pause_mission(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        return {"mission": _dots().pause_mission(mission_id, actor=body.actor, reason=body.reason)}

    @router.post("/missions/{mission_id}/cancel")
    @_guarded
    def cancel_mission(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        return {"mission": _dots().cancel_mission(mission_id, actor=body.actor, reason=body.reason)}

    @router.post("/missions/{mission_id}/recover")
    @_guarded
    def recover_mission(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        return _dots().recover_mission(mission_id, actor=body.actor, reason=body.reason)

    @router.post("/missions/{mission_id}/resume")
    @_guarded
    def resume_mission(mission_id: str, body: ResumeMissionRequest) -> dict[str, Any]:
        return _dots().resume_mission(
            mission_id,
            actor=body.actor,
            reason=body.reason,
            instruction=body.instruction,
            wait=body.wait,
        )

    @router.post("/missions/{mission_id}/clear-taint")
    @_guarded
    def clear_mission_taint(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        return {"mission": _dots().clear_taint(mission_id, actor=body.actor, reason=body.reason)}

    @router.get("/missions/{mission_id}/stream")
    async def stream_mission(
        mission_id: str,
        request: Request,
        after_seq: int = Query(default=0, ge=0),
        once: bool = Query(default=False),
        follow: bool = Query(default=True),
        heartbeat_sec: float = Query(default=10.0, ge=0.1, le=60.0),
    ) -> StreamingResponse:
        dots = _dots()
        if dots.missions.get_mission(mission_id) is None:
            raise HTTPException(status_code=404, detail=f"unknown mission {mission_id!r}")
        raw_last_id = request.headers.get("last-event-id", "").strip()
        cursor = max(after_seq, int(raw_last_id)) if raw_last_id.isdigit() else after_seq

        async def _event_generator() -> AsyncIterator[str]:
            nonlocal cursor
            for evt in dots.events.events_after(mission_id, cursor):
                cursor = evt.seq
                yield evt.to_sse()
            if once or not follow:
                return
            while True:
                if await request.is_disconnected():
                    return
                current = dots.missions.get_mission(mission_id)
                if current is not None and not dots.is_mission_busy(mission_id) and current.status in RUN_TERMINAL:
                    for evt in dots.events.events_after(mission_id, cursor):
                        cursor = evt.seq
                        yield evt.to_sse()
                    end_payload = json.dumps({"mission_id": mission_id, "status": current.status.value}, ensure_ascii=False)
                    yield f"event: stream_end\ndata: {end_payload}\n\n"
                    return
                batch = await asyncio.to_thread(dots.events.wait_for_events, mission_id, after_seq=cursor, timeout_sec=heartbeat_sec)
                if batch:
                    for evt in batch:
                        cursor = evt.seq
                        yield evt.to_sse()
                else:
                    yield ": heartbeat\n\n"

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    @router.get("/approvals")
    def list_approvals(
        mission_id: str = Query(default=""),
        status: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return {
            "approvals": _dots().list_approvals(mission_id=mission_id, status=status, limit=limit),
            "signature_enforced": _dots().identity.enforced,
        }

    @router.post("/approvals/{outbox_id}/approve")
    @_guarded
    def approve_outbox(outbox_id: str, body: ApproveOutboxRequest) -> dict[str, Any]:
        return _dots().approve_outbox(
            outbox_id,
            approved_by=body.approved_by,
            signature=body.signature,
            expected_args_digest=body.expected_args_digest,
            auto_resume=body.auto_resume,
            wait=body.wait,
            confirm_restored=body.confirm_restored,
        )

    @router.post("/approvals/{outbox_id}/reject")
    @_guarded
    def reject_outbox(outbox_id: str, body: RejectOutboxRequest) -> dict[str, Any]:
        return _dots().reject_outbox(outbox_id, rejected_by=body.rejected_by, reason=body.reason)

    @router.get("/memories")
    @_guarded
    def list_memories(
        scope: str = Query(default=""),
        layer: str = Query(default=""),
        include_tainted: bool = Query(default=False),
        include_superseded: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        return _dots().memory_snapshot(
            scopes=(scope,) if scope else (),
            layer=layer,
            include_tainted=include_tainted,
            include_superseded=include_superseded,
            limit=limit,
        )

    @router.get("/memories/nebula")
    def get_memory_nebula(include_superseded: bool = Query(default=True), include_tainted: bool = Query(default=True)) -> dict[str, Any]:
        return _dots().memory_nebula(include_superseded=include_superseded, include_tainted=include_tainted)

    @router.post("/memories/nebula/seed-demo")
    @_guarded
    def post_seed_demo_nebula(reset: bool = Query(default=False), actor: str = Query(default="owner")) -> dict[str, Any]:
        return {**_dots().seed_demo_nebula(reset=reset, actor=actor), "nebula": _dots().memory_nebula()}

    @router.delete("/memories/nebula/seed-demo")
    @_guarded
    def delete_seed_demo_nebula(actor: str = Query(default="owner")) -> dict[str, Any]:
        return {**_dots().clear_demo_nebula(actor=actor), "nebula": _dots().memory_nebula()}

    @router.get("/memories/recall")
    def recall_memories(
        q: str = Query(default="", max_length=500),
        query: str = Query(default="", max_length=500),
        scope: str = Query(default="global"),
        limit: int = Query(default=8, ge=1, le=30),
        include_tainted: bool = Query(default=False),
    ) -> dict[str, Any]:
        effective_q = (q or query).strip()
        if not effective_q:
            raise HTTPException(status_code=422, detail="query parameter 'q' or 'query' is required")
        hits = _dots().memory.recall(effective_q, scopes=(scope,), limit=limit, include_tainted=include_tainted, reinforce_hits=False)
        return {"query": effective_q, "hits": [h.to_dict() for h in hits]}

    @router.post("/memories", status_code=201)
    @_guarded
    def save_memory(body: SaveMemoryRequest) -> dict[str, Any]:
        return _dots().save_memory(
            layer=body.layer,
            content=body.content,
            scope=body.scope,
            memory_key=body.memory_key,
            importance=body.importance,
            pinned=body.pinned,
            confirmed_by=body.confirmed_by,
            tainted=body.tainted,
            source_ref=body.source_ref,
        )

    @router.post("/memories/{memory_id}/confirm")
    @_guarded
    def confirm_memory(memory_id: str, body: ConfirmMemoryRequest) -> dict[str, Any]:
        rec = _dots().confirm_memory(
            memory_id,
            confirmed_by=body.confirmed_by,
            pin=body.pin,
            promote_layer=body.promote_layer,
            importance=body.importance,
        )
        return {"memory": rec.to_dict()}

    @router.post("/memories/{memory_id}/reinforce")
    @_guarded
    def reinforce_memory(memory_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        return {"memory": _dots().reinforce_memory(memory_id, actor=body.actor)}

    @router.post("/memories/{memory_id}/evolve")
    @_guarded
    def evolve_memory(memory_id: str, body: EvolveMemoryRequest) -> dict[str, Any]:
        return _dots().evolve_memory(
            memory_id,
            new_content=body.new_content,
            actor=body.actor,
            confirmed_by=body.confirmed_by,
            source_ref=body.source_ref,
        )

    @router.delete("/memories/{memory_id}")
    @_guarded
    def delete_memory(memory_id: str, actor: str = Query(default="owner")) -> dict[str, Any]:
        if not _dots().delete_memory(memory_id, actor=actor):
            raise HTTPException(status_code=404, detail=f"unknown memory {memory_id!r}")
        return {"deleted": True, "memory_id": memory_id}

    @router.post("/memories/prune")
    @_guarded
    def prune_cold_memories(body: PruneMemoriesRequest) -> dict[str, Any]:
        return _dots().prune_memories(
            scopes=tuple(body.scopes),
            threshold=body.threshold,
            dry_run=body.dry_run,
            actor=body.actor,
        )

    @router.get("/channels")
    def list_channels() -> dict[str, Any]:
        return {"channels": _dots().channels.channels(), "recent_receipts": _dots().channels.recent_receipts(limit=25)}

    @router.get("/triggers")
    def list_triggers(mission_id: str = Query(default="")) -> dict[str, Any]:
        dots = _dots()
        templates = [
            {
                **{k: (v.value if hasattr(v, "value") else list(v) if isinstance(v, tuple) else v) for k, v in tpl.items()},
                "timezone": dots.triggers.timezone_name,
            }
            for tpl in TASK_PLAN_TEMPLATES.values()
        ]
        triggers_desc = []
        for item in dots.triggers.describe_all_triggers(mission_id=mission_id):
            row = dict(item)
            if str(row.get("kind") or "") == TriggerKind.WEBHOOK.value:
                tid = str(row.get("trigger_id") or "")
                row["webhook_path"] = f"/api/dots/triggers/{tid}/webhook"
                row["webhook_secret_configured"] = dots.has_webhook_secret(tid)
            triggers_desc.append(row)
        return {
            "triggers": triggers_desc,
            "templates": templates,
            "recent_runs": [r.to_dict() for r in dots.triggers.list_runs(limit=20)],
            "timezone": dots.triggers.timezone_name,
            "kill_switch": dots.triggers.kill_switch_status(),
            "daemon_running": dots.triggers.is_running,
        }

    @router.get("/triggers/runs")
    def list_trigger_runs(trigger_id: str = Query(default=""), limit: int = Query(default=30, ge=1, le=200)) -> dict[str, Any]:
        return {"runs": [r.to_dict() for r in _dots().triggers.list_runs(trigger_id=trigger_id, limit=limit)]}

    @router.post("/triggers", status_code=201)
    @_guarded
    def create_trigger(body: CreateTriggerRequest) -> dict[str, Any]:
        dots = _dots()
        described = dots.create_trigger(
            mission_id=body.mission_id,
            kind=body.kind,
            schedule_or_pattern=body.schedule_or_pattern,
            min_interval_sec=body.min_interval_sec,
            max_fires_per_day=body.max_fires_per_day,
            enabled=body.enabled,
            actor=body.actor,
            template_id=body.template_id,
            name=body.name,
            timezone=body.timezone,
            task_goal=body.task_goal,
            data_sources=body.data_sources,
            output_path=body.output_path,
            completion_criteria=body.completion_criteria,
            notify_mode=body.notify_mode,
            token_budget=body.token_budget,
        )
        out: dict[str, Any] = {"trigger": dict(described), "daemon_running": dots.triggers.is_running}
        if str(described.get("kind") or "") == TriggerKind.WEBHOOK.value:
            tid = str(described.get("trigger_id") or "")
            out["trigger"]["webhook_path"] = f"/api/dots/triggers/{tid}/webhook"
            if body.require_secret and tid:
                secret = dots.set_webhook_secret(tid)
                out["trigger"]["webhook_secret_configured"] = True
                out["webhook_secret"] = secret
            else:
                out["trigger"]["webhook_secret_configured"] = dots.has_webhook_secret(tid)
        return out

    @router.post("/triggers/tick")
    def tick_triggers() -> dict[str, Any]:
        return {"decisions": [d.to_dict() for d in _dots().triggers.tick()]}

    @router.post("/triggers/{trigger_id}/toggle")
    @_guarded
    def toggle_trigger(trigger_id: str, body: ToggleTriggerRequest) -> dict[str, Any]:
        return {
            "trigger": _dots().toggle_trigger(trigger_id, body.enabled),
            "daemon_running": _dots().triggers.is_running,
        }

    @router.post("/triggers/{trigger_id}/webhook")
    @_guarded
    async def fire_webhook_trigger(trigger_id: str, request: Request) -> dict[str, Any]:
        dots = _dots()
        raw_body = await request.body()
        secret_hdr = request.headers.get("x-webhook-secret", "")
        sig_hdr = request.headers.get("x-webhook-signature", "") or request.headers.get("x-hub-signature-256", "")
        if not dots.verify_webhook_request(
            trigger_id,
            raw_body=raw_body,
            secret_header=secret_hdr,
            signature_header=sig_hdr,
        ):
            raise HTTPException(status_code=401, detail="invalid_webhook_signature")
        try:
            raw_data = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=f"invalid JSON body: {exc}") from exc
        if not isinstance(raw_data, dict):
            raise HTTPException(status_code=422, detail="webhook body must be a JSON object")
        body = WebhookFireRequest(**raw_data)
        return {"decision": dots.triggers.fire_webhook(trigger_id, payload=body.payload, dedup_key=body.dedup_key).to_dict()}

    @router.get("/kill-switch")
    def get_kill_switch() -> dict[str, Any]:
        return {"kill_switch": _dots().triggers.kill_switch_status()}

    @router.post("/kill-switch")
    @_guarded
    def set_kill_switch(body: KillSwitchRequest) -> dict[str, Any]:
        return {"kill_switch": _dots().set_kill_switch(active=body.active, actor=body.actor, reason=body.reason)}

    @router.post("/missions/{mission_id}/verify")
    def verify_mission(mission_id: str, body: VerifyMissionRequest) -> dict[str, Any]:
        dots = _dots()
        r = dots.verifier.verify_mission(
            mission_id,
            expected_files=tuple(body.expected_files),
            auto_pause_on_drift=body.auto_pause_on_drift,
            actor=body.actor,
        )
        ws_root = dots._mission_workspace_dir(mission_id) if dots.missions.get_mission(mission_id) is not None else None
        seal = dots.verifier.compute_truth_seal(
            mission_id,
            expected_files=tuple(body.expected_files),
            workspace_root=ws_root,
        )
        return {"verification": r.to_dict(), "truth_seal": seal}

    @router.get("/missions/{mission_id}/truth-seal")
    @_guarded
    def get_mission_truth_seal(
        mission_id: str,
        draft_path: str = Query(default="", max_length=512),
    ) -> dict[str, Any]:
        dots = _dots()
        ws_root = dots._mission_workspace_dir(mission_id)
        seal = dots.verifier.compute_truth_seal(
            mission_id,
            draft_path=draft_path,
            workspace_root=ws_root,
        )
        return {**seal, "truth_seal": seal}

    @router.post("/missions/{mission_id}/export")
    @_guarded
    def export_mission_deliverable(mission_id: str, body: ExportDeliverableRequest) -> Response:
        dots = _dots()
        ws_root = dots._mission_workspace_dir(mission_id)
        seal = dots.verifier.compute_truth_seal(
            mission_id,
            draft_path=body.path,
            workspace_root=ws_root,
        )
        commitments = [c.to_dict() for c in dots.proactive.list_commitments(mission_id=mission_id, limit=50)]
        try:
            payload, media_type, filename = export_draft_deliverable(
                ws_root,
                body.path,
                body.format,
                strip_citations=body.strip_citations,
                truth_seal=seal,
                commitments=commitments,
            )
        except FileNotFoundError as err:
            raise DotsFileNotFound(str(err)) from err
        ascii_fallback = "".join(ch if (32 <= ord(ch) < 127 and ch not in '"\\;/') else "_" for ch in filename) or f"export.{body.format}"
        disposition = f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{quote(filename, safe="")}'
        return Response(
            content=payload,
            media_type=media_type,
            headers={
                "Content-Disposition": disposition,
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.post("/missions/{mission_id}/redteam")
    @_guarded
    def run_mission_redteam(mission_id: str, body: RedTeamReviewRequest) -> dict[str, Any]:
        import daedalus.harness.loop as _loop_mod
        from daedalus.harness.workspace import LocalDirWorkspace

        dots = _dots()
        ws_root = dots._mission_workspace_dir(mission_id)
        ws = LocalDirWorkspace(ws_root, blob_store=dots.blob_store)
        resolved = ws.resolve_path(body.draft_path, for_write=False)
        if not resolved.is_file():
            raise DotsFileNotFound(f"draft file not found: {body.draft_path!r}")
        norm_draft = resolved.relative_to(ws_root).as_posix()
        draft_text = read_utf8_exact(resolved)
        draft_sha = sha256_text(draft_text)
        baseline_audit = audit_draft_evidence(ws_root, norm_draft, draft_text)

        # Build deterministic baseline findings so redteam NEVER hides objective evidence issues.
        baseline_findings: list[dict[str, Any]] = []
        f_seq = 0
        for item in baseline_audit.get("broken_citations") or ():
            f_seq += 1
            baseline_findings.append(
                {
                    "finding_id": f"f_{f_seq:02d}",
                    "severity": "critical",
                    "category": "source_conflict",
                    "draft_line": int(item.get("line") or 1),
                    "excerpt": str(item.get("raw") or "")[:240],
                    "evidence_ref": str(item.get("path") or ""),
                    "challenge": f"引用的源文件不存在或无法解析：{item.get('path', '')}",
                    "suggested_patch": {
                        "target_text": str(item.get("raw") or ""),
                        "replacement_text": "[待补充有效来源]",
                    },
                }
            )
        for item in baseline_audit.get("stale_citations") or ():
            f_seq += 1
            raw_c = str(item.get("raw") or "")
            old_h = str(item.get("short_hash") or "")
            new_h = str(item.get("current_hash") or "")
            baseline_findings.append(
                {
                    "finding_id": f"f_{f_seq:02d}",
                    "severity": "major",
                    "category": "stale_citation",
                    "draft_line": int(item.get("line") or 1),
                    "excerpt": raw_c[:240],
                    "evidence_ref": f"{item.get('path', '')} @{new_h}".strip(),
                    "challenge": f"源文件已更新（引用 @{old_h} → 当前 @{new_h}），需重新核对原句口径。",
                    "suggested_patch": {
                        "target_text": raw_c,
                        "replacement_text": raw_c.replace(f"@{old_h}", f"@{new_h}") if (old_h and new_h) else raw_c,
                    },
                }
            )
        for item in baseline_audit.get("uncited_claims") or ():
            f_seq += 1
            txt = str(item.get("text") or "")
            baseline_findings.append(
                {
                    "finding_id": f"f_{f_seq:02d}",
                    "severity": "major",
                    "category": "uncited_claim",
                    "draft_line": int(item.get("line") or 1),
                    "excerpt": txt[:240],
                    "evidence_ref": "",
                    "challenge": "事实性结论缺少有效的 [来源: path#heading @short_hash] 出处标注。",
                    "suggested_patch": {
                        "target_text": txt,
                        "replacement_text": f"{txt} [待补充来源]",
                    },
                }
            )
        for item in baseline_audit.get("conflicts") or ():
            f_seq += 1
            txt = str(item.get("text") or "")
            baseline_findings.append(
                {
                    "finding_id": f"f_{f_seq:02d}",
                    "severity": "major",
                    "category": "source_conflict",
                    "draft_line": int(item.get("line") or 1),
                    "excerpt": txt[:240],
                    "evidence_ref": "",
                    "challenge": "草稿中存在未解决的口径冲突标记，建议明确裁决依据。",
                    "suggested_patch": {
                        "target_text": txt,
                        "replacement_text": txt,
                    },
                }
            )
        for item in baseline_audit.get("unresolved_items") or ():
            f_seq += 1
            txt = str(item.get("text") or "")
            baseline_findings.append(
                {
                    "finding_id": f"f_{f_seq:02d}",
                    "severity": "minor",
                    "category": "missing_owner_due",
                    "draft_line": int(item.get("line") or 1),
                    "excerpt": txt[:240],
                    "evidence_ref": "",
                    "challenge": "待办或待确认事项缺少明确的负责人或截止日期。",
                    "suggested_patch": {
                        "target_text": txt,
                        "replacement_text": f"{txt}（负责人：未明确；截止：未明确）",
                    },
                }
            )

        # Bridge to Track B (03C) read-only RedTeam engine when available & model is configured.
        redteam_fn = getattr(_loop_mod, "run_redteam_review", None)
        if callable(redteam_fn):
            try:
                model_client = dots._model_factory()
                rt_result = redteam_fn(
                    model=model_client,
                    workspace=ws,
                    draft_path=norm_draft,
                    focus=body.focus,
                    max_tokens=body.max_tokens,
                    mission_id=mission_id,
                    baseline_audit=baseline_audit,
                )
                if isinstance(rt_result, dict):
                    res_dict = dict(rt_result)
                elif hasattr(rt_result, "to_dict"):
                    res_dict = dict(rt_result.to_dict())
                else:
                    res_dict = {}
                merged_findings = list(res_dict.get("findings") or [])
                if not merged_findings and baseline_findings:
                    merged_findings = baseline_findings
                return {
                    "review_id": str(res_dict.get("review_id") or new_id("rt")),
                    "mission_id": mission_id,
                    "draft_path": norm_draft,
                    "draft_sha256": str(res_dict.get("draft_sha256") or draft_sha),
                    "status": str(res_dict.get("status") or "COMPLETED"),
                    "tokens_used": int(res_dict.get("tokens_used") or 0),
                    "token_budget": int(res_dict.get("token_budget") or body.max_tokens),
                    "summary": str(res_dict.get("summary") or f"发现 {len(merged_findings)} 项待修订质询"),
                    "findings": merged_findings,
                    "blocked_write_attempts": int(res_dict.get("blocked_write_attempts") or 0),
                    "reviewed_at": str(res_dict.get("reviewed_at") or utc_now()),
                }
            except Exception:  # noqa: BLE001
                return {
                    "review_id": new_id("rt"),
                    "mission_id": mission_id,
                    "draft_path": norm_draft,
                    "draft_sha256": draft_sha,
                    "status": "FAILED_CLOSED",
                    "tokens_used": 0,
                    "token_budget": int(body.max_tokens),
                    "summary": f"红队模型审校未完成，已 Fail-Closed 保留 {len(baseline_findings)} 项确定性证据审计发现",
                    "findings": baseline_findings,
                    "blocked_write_attempts": 0,
                    "reviewed_at": utc_now(),
                }

        return {
            "review_id": new_id("rt"),
            "mission_id": mission_id,
            "draft_path": norm_draft,
            "draft_sha256": draft_sha,
            "status": "COMPLETED",
            "tokens_used": 0,
            "token_budget": int(body.max_tokens),
            "summary": (
                f"确定性红队审计发现 {len(baseline_findings)} 项证据/口径问题"
                if baseline_findings
                else "确定性红队审计未发现断链、过期或无据断言"
            ),
            "findings": baseline_findings,
            "blocked_write_attempts": 0,
            "reviewed_at": utc_now(),
        }

    @router.post("/missions/{mission_id}/redteam/apply")
    @_guarded
    def apply_mission_redteam_patches(mission_id: str, body: RedTeamApplyRequest) -> dict[str, Any]:
        import os

        from daedalus.harness.tools.filesystem import SnapshotLedger
        from daedalus.harness.workspace import LocalDirWorkspace
        from daedalus.security.outbound import assert_outbound_clean

        dots = _dots()
        ws_root = dots._mission_workspace_dir(mission_id)
        ws = LocalDirWorkspace(ws_root, blob_store=dots.blob_store)
        resolved = ws.resolve_path(body.draft_path, for_write=True)
        norm_rel = resolved.relative_to(ws_root).as_posix()
        if not norm_rel.startswith("drafts/"):
            raise BoundaryViolation(f"局部修订仅允许修改 drafts/ 目录内草稿，拒绝写入：{norm_rel!r}")
        if not resolved.is_file():
            raise DotsFileNotFound(f"draft file not found: {norm_rel!r}")

        current_text = read_utf8_exact(resolved)
        before_sha = sha256_text(current_text)
        expected = body.expected_draft_sha256.strip().lower()
        if not before_sha.lower().startswith(expected) or (len(expected) == 64 and before_sha.lower() != expected):
            raise HTTPException(
                status_code=409,
                detail=f"draft_sha256_mismatch: expected {expected}, actual {before_sha}",
            )

        updated_text = current_text
        applied_count = 0
        for patch in body.patches:
            assert_outbound_clean(patch.replacement_text, where="redteam_apply_patch")
            if patch.target_text not in updated_text:
                raise HTTPException(
                    status_code=409,
                    detail=f"patch target_text not found in {norm_rel} (finding_id={patch.finding_id or '?'})",
                )
            updated_text = updated_text.replace(patch.target_text, patch.replacement_text, 1)
            applied_count += 1

        assert_outbound_clean(updated_text, where="redteam_apply_result")

        # Mandatory pre-write snapshot persisted into mission SnapshotLedger for 100% rollback.
        snapshot = ws._capture_snapshot(resolved, norm_rel)
        ledger = SnapshotLedger(persist_path=dots._mission_snapshots_path(mission_id))
        ledger.record(snapshot)

        # Atomic replace write.
        tmp_path = resolved.with_name(f".{resolved.name}.{new_id('rtapply')}")
        try:
            tmp_path.write_text(updated_text, encoding="utf-8")
            os.replace(tmp_path, resolved)
        finally:
            tmp_path.unlink(missing_ok=True)

        after_sha = sha256_text(updated_text)
        dots.events.publish(
            mission_id,
            "redteam_patches_applied",
            {
                "actor": body.actor,
                "draft_path": norm_rel,
                "snapshot_id": snapshot.snapshot_id,
                "before_sha256": before_sha,
                "after_sha256": after_sha,
                "applied_count": applied_count,
            },
            actor=body.actor,
        )
        return {
            "ok": True,
            "draft_path": norm_rel,
            "snapshot_id": snapshot.snapshot_id,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "applied_count": applied_count,
        }

    # ------------------------------------------------------------------ C02 Sandbox & Arena routes
    @router.get("/sandbox/status")
    @_guarded
    def get_sandbox_status() -> dict[str, Any]:
        from daedalus.harness.share_service import sandbox_status

        return sandbox_status(_dots())

    @router.post("/sandbox/acts/{act_id}/run")
    @_guarded
    def post_run_sandbox_act(act_id: str) -> dict[str, Any]:
        from daedalus.harness.share_service import run_sandbox_act

        return run_sandbox_act(_dots(), act_id)

    @router.post("/sandbox/arena/run")
    @_guarded
    def post_run_sandbox_arena(body: SandboxArenaRunRequest | None = None) -> dict[str, Any]:
        from daedalus.harness.share_service import run_sandbox_arena

        ids = body.scenario_ids if body is not None else []
        return run_sandbox_arena(_dots(), scenario_ids=ids)

    @router.delete("/sandbox")
    @_guarded
    def delete_sandbox_state(actor: str = Query(default="owner")) -> dict[str, Any]:
        from daedalus.harness.share_service import reset_sandbox

        return reset_sandbox(_dots(), actor=actor)

    @router.post("/sandbox/reset")
    @_guarded
    def post_reset_sandbox_state(body: SandboxResetRequest | None = None) -> dict[str, Any]:
        from daedalus.harness.share_service import reset_sandbox

        actor = body.actor if body is not None else "owner"
        return reset_sandbox(_dots(), actor=actor)

    # ------------------------------------------------------------------ C04 Custom Personas routes
    @router.get("/personas")
    @_guarded
    def get_personas() -> dict[str, Any]:
        from daedalus.harness.share_service import list_personas

        return {"personas": list_personas(_dots().workspace_root)}

    @router.post("/personas", status_code=201)
    @_guarded
    def post_upsert_persona(body: PersonaUpsertRequest) -> dict[str, Any]:
        from daedalus.harness.share_service import upsert_persona

        rec = upsert_persona(
            _dots().workspace_root,
            {
                "persona_id": body.persona_id,
                "name": body.name,
                "description": body.description,
                "system_guidance": body.system_guidance,
                "default_effort": body.default_effort,
                "icon": body.icon,
            },
        )
        return {"persona": rec}

    @router.delete("/personas/{persona_id}")
    @_guarded
    def delete_custom_persona(persona_id: str) -> dict[str, Any]:
        from daedalus.harness.share_service import delete_persona

        if not delete_persona(_dots().workspace_root, persona_id):
            raise HTTPException(status_code=404, detail=f"unknown persona {persona_id!r}")
        return {"deleted": True, "persona_id": persona_id}

    # ------------------------------------------------------------------ C06 Fast Capture & Inbox routes
    @router.post("/capture/clip", status_code=201)
    @_guarded
    def post_capture_clip(body: CaptureClipRequest) -> dict[str, Any]:
        from daedalus.harness.share_service import handle_capture_clip

        return handle_capture_clip(
            _dots(),
            url=body.url,
            title=body.title,
            content=body.content,
            mission_id=body.mission_id,
            tags=body.tags,
            actor=body.actor,
        )

    @router.get("/capture/bookmarklet")
    def get_capture_bookmarklet(request: Request) -> dict[str, Any]:
        from daedalus.harness.share_service import build_bookmarklet_metadata

        return build_bookmarklet_metadata(str(request.base_url).rstrip("/"))

    @router.post("/capture/inbox/scan")
    @_guarded
    def post_scan_inbox(body: InboxScanRequest | None = None) -> dict[str, Any]:
        from daedalus.harness.share_service import scan_inbox_directory

        mid = body.mission_id if body is not None else ""
        actor = body.actor if body is not None else "inbox_scanner"
        return scan_inbox_directory(_dots(), mission_id=mid, actor=actor)

    @router.get("/digest")
    def daily_digest(day: str = Query(default=""), push: bool = Query(default=False)) -> dict[str, Any]:
        v = _dots().verifier
        digest = v.push_daily_digest(day_iso=day) if push else v.generate_daily_digest(day_iso=day, record_event=False)
        return {"digest": digest.to_dict()}

    @router.get("/work-brief")
    def daily_work_brief(day: str = Query(default=""), push: bool = Query(default=False)) -> dict[str, Any]:
        dots = _dots()
        return {"brief": dots.push_work_brief(day_iso=day) if push else dots.build_work_brief(day_iso=day)}

    @router.get("/connectors")
    def list_connectors() -> dict[str, Any]:
        return {"connectors": _dots().mcp_hub.list_connectors()}

    @router.post("/connectors", status_code=201)
    @_guarded
    def upsert_connector(body: ConnectorUpsertRequest) -> dict[str, Any]:
        conn = _dots().mcp_hub.upsert_connector(
            connector_id=body.connector_id,
            name=body.name,
            description=body.description,
            allowed_tools=body.allowed_tools,
            allowed_domains=body.allowed_domains,
            secret_env=body.secret_env,
            header_name=body.header_name,
            header_prefix=body.header_prefix,
            secret_value=body.secret_value,
            persist_secret=body.persist_secret,
        )
        return {"connector": conn}

    @router.delete("/connectors/{connector_id}")
    @_guarded
    def delete_connector(connector_id: str) -> dict[str, Any]:
        if not _dots().mcp_hub.delete_connector(connector_id):
            raise HTTPException(status_code=404, detail=f"unknown connector {connector_id!r}")
        return {"deleted": True, "connector_id": connector_id}

    @router.get("/mcp/servers")
    def list_mcp_servers() -> dict[str, Any]:
        return {"servers": _dots().mcp_hub.list_servers()}

    @router.post("/mcp/servers", status_code=201)
    @_guarded
    def upsert_mcp_server(body: McpServerUpsertRequest) -> dict[str, Any]:
        server = _dots().mcp_hub.upsert_server(
            {
                "server_id": body.server_id,
                "name": body.name,
                "transport": body.transport,
                "command": body.command,
                "cwd": body.cwd,
                "url": body.url,
                "allowed_domains": body.allowed_domains,
                "allow_loopback": body.allow_loopback,
                "connector_id": body.connector_id,
                "secret_env_name": body.secret_env_name,
                "default_risk": body.default_risk,
                "risk_overrides": body.risk_overrides,
                "tainted_output": body.tainted_output,
                "enabled": body.enabled,
                "timeout_sec": body.timeout_sec,
            }
        )
        return {"server": server}

    @router.post("/mcp/servers/{server_id}/toggle")
    @_guarded
    def toggle_mcp_server(server_id: str, body: McpServerToggleRequest) -> dict[str, Any]:
        return {"server": _dots().mcp_hub.toggle_server(server_id, body.enabled)}

    @router.post("/mcp/servers/{server_id}/probe")
    @_guarded
    def probe_mcp_server(server_id: str) -> dict[str, Any]:
        return _dots().mcp_hub.probe_server(server_id)

    @router.delete("/mcp/servers/{server_id}")
    @_guarded
    def delete_mcp_server(server_id: str) -> dict[str, Any]:
        if not _dots().mcp_hub.delete_server(server_id):
            raise HTTPException(status_code=404, detail=f"unknown MCP server {server_id!r}")
        return {"deleted": True, "server_id": server_id}

    @router.get("/recipes")
    def list_recipes() -> dict[str, Any]:
        return {"recipes": _dots().recipes.list_recipes()}

    @router.post("/recipes", status_code=201)
    @_guarded
    def upsert_recipe(body: RecipeUpsertRequest) -> dict[str, Any]:
        rec = _dots().recipes.upsert_recipe(
            {
                "recipe_id": body.recipe_id,
                "name": body.name,
                "description": body.description,
                "category": body.category,
                "steps": [
                    {
                        "step_id": s.step_id,
                        "title": s.title,
                        "instruction": s.instruction,
                        "expected_output": s.expected_output,
                        "requires_approval": s.requires_approval,
                    }
                    for s in body.steps
                ],
                "data_sources": body.data_sources,
                "enabled_capabilities": body.enabled_capabilities,
                "role_preset": body.role_preset,
                "thinking_effort": body.thinking_effort,
                "output_path": body.output_path,
                "completion_criteria": body.completion_criteria,
                "schedule_kind": body.schedule_kind,
                "schedule_spec": body.schedule_spec,
                "token_budget": body.token_budget,
            }
        )
        return {"recipe": rec}

    @router.delete("/recipes/{recipe_id}")
    @_guarded
    def delete_recipe(recipe_id: str) -> dict[str, Any]:
        if not _dots().recipes.delete_recipe(recipe_id):
            raise HTTPException(status_code=404, detail=f"unknown recipe {recipe_id!r}")
        return {"deleted": True, "recipe_id": recipe_id}

    @router.post("/recipes/{recipe_id}/run")
    @_guarded
    def run_recipe_endpoint(recipe_id: str, body: RecipeRunRequest) -> JSONResponse:
        res = _dots().run_recipe(
            recipe_id,
            mission_id=body.mission_id,
            workspace_root=body.workspace_root,
            extra_input=body.extra_input,
            wait=body.wait,
            actor=body.actor,
        )
        return JSONResponse(status_code=200 if body.wait else 202, content=res)

    @router.post("/recipes/{recipe_id}/schedule", status_code=201)
    @_guarded
    def schedule_recipe_endpoint(recipe_id: str, body: RecipeScheduleRequest) -> dict[str, Any]:
        return _dots().bind_recipe_to_trigger(
            recipe_id,
            mission_id=body.mission_id,
            kind=body.kind,
            schedule_or_pattern=body.schedule_or_pattern,
            max_fires_per_day=body.max_fires_per_day,
            timezone=body.timezone,
            require_secret=body.require_secret,
            actor=body.actor,
        )

    @router.get("/radar")
    @_guarded
    def get_radar(
        scan: bool = Query(default=False),
        fetch_remote: bool = Query(default=False),
        day: str = Query(default=""),
        source_kind: str = Query(default=""),
        status: str = Query(default=""),
        include_dismissed: bool = Query(default=False),
    ) -> dict[str, Any]:
        return _dots().get_radar_snapshot(
            scan=scan,
            include_remote=fetch_remote,
            day_iso=day,
            source_kind=source_kind,
            status=status,
            include_dismissed=include_dismissed,
        )

    @router.get("/radar/sources")
    def list_radar_sources() -> dict[str, Any]:
        return {"sources": _dots().radar.list_sources()}

    @router.post("/radar/sources", status_code=201)
    @_guarded
    def add_radar_source(body: RadarSourceCreateRequest) -> dict[str, Any]:
        source = _dots().radar.add_source(
            kind=body.kind,
            label=body.label,
            path=body.path,
            agent_type=body.agent_type,
            fetch_remote=body.fetch_remote,
            enabled=body.enabled,
        )
        _dots().radar.scan(include_remote=body.fetch_remote)
        return {"source": source}

    @router.post("/radar/sources/{source_id}/toggle")
    @_guarded
    def toggle_radar_source(source_id: str, body: RadarSourceToggleRequest) -> dict[str, Any]:
        return {"source": _dots().radar.update_source(source_id, enabled=body.enabled, fetch_remote=body.fetch_remote, label=body.label)}

    @router.delete("/radar/sources/{source_id}")
    def delete_radar_source(source_id: str) -> dict[str, Any]:
        if not _dots().radar.delete_source(source_id):
            raise HTTPException(status_code=404, detail=f"未找到监控源：{source_id!r}")
        return {"deleted": True, "source_id": source_id}

    @router.post("/radar/discover")
    @_guarded
    def discover_radar_sources(body: RadarDiscoverRequest) -> dict[str, Any]:
        candidates = _dots().radar.discover_local_candidates(auto_add=body.auto_add)
        if body.auto_add:
            _dots().radar.scan(include_remote=False)
        return {"candidates": candidates, "sources": _dots().radar.list_sources()}

    @router.post("/radar/scan")
    @_guarded
    def scan_radar_sources(body: RadarScanRequest) -> dict[str, Any]:
        scan_result = _dots().radar.scan(include_remote=body.fetch_remote, lookback_days=body.lookback_days)
        return {"scan_result": scan_result, **_dots().get_radar_snapshot(scan=False)}

    @router.post("/radar/ingest", status_code=201)
    @_guarded
    def ingest_radar_item(body: RadarIngestRequest) -> dict[str, Any]:
        return {
            "item": _dots().radar.ingest_item(
                title=body.title,
                summary=body.summary,
                status=body.status,
                outcome=body.outcome,
                deliverables=body.deliverables,
                source_kind=body.source_kind,
                source_label=body.source_label,
                ref_id=body.ref_id,
                workspace_path=body.workspace_path,
                day_iso=body.day,
            )
        }

    @router.post("/radar/items/{item_id}/dismiss")
    @_guarded
    def dismiss_radar_item(item_id: str, body: RadarDismissRequest) -> dict[str, Any]:
        return {"item": _dots().radar.dismiss_item(item_id, dismissed=body.dismissed)}

    @router.post("/radar/items/{item_id}/promote")
    @_guarded
    def promote_radar_item(item_id: str) -> dict[str, Any]:
        return _dots().promote_radar_item_to_mission(item_id)

    @router.get("/radar/daily-report")
    @_guarded
    def get_daily_radar_report(
        day: str = Query(default="yesterday"),
        scan: bool = Query(default=False),
        fetch_remote: bool = Query(default=False),
        push: bool = Query(default=False),
    ) -> dict[str, Any]:
        return {"report": _dots().build_daily_report(day_iso=day, scan=scan, include_remote=fetch_remote, push=push)}

    @router.get("/mobile/status")
    def get_mobile_status(request: Request) -> dict[str, Any]:
        payload = _dots().get_mobile_status()
        guard = getattr(request.app.state, "access", None)
        auth_hdr = (request.headers.get("authorization") or "").strip()
        if guard is not None and auth_hdr.lower().startswith("bearer "):
            dev_id = guard.resolve_device_id(auth_hdr[7:].strip())
            if dev_id:
                payload["authenticated_device_id"] = dev_id
        return payload

    @router.get("/mobile/devices")
    def list_mobile_devices(request: Request) -> dict[str, Any]:
        guard = getattr(request.app.state, "access", None)
        return {"devices": guard.list_devices() if guard is not None else []}

    @router.post("/mobile/devices", status_code=201)
    def issue_mobile_device(body: MobilePairDeviceRequest, request: Request) -> dict[str, Any]:
        guard = getattr(request.app.state, "access", None)
        if guard is None:
            raise HTTPException(status_code=503, detail="access_control_unavailable")
        issued = guard.issue_device_token(
            name=body.name,
            platform=body.platform,
            capabilities=body.capabilities,
            ttl_days=body.ttl_days,
            expires_in_sec=body.expires_in_sec,
        )
        base_url = str(request.base_url).rstrip("/")
        pair_uri = (
            f"daewings://pair?server={quote(base_url, safe='')}"
            f"&token={quote(issued['token'], safe='')}"
            f"&name={quote(issued['device']['name'], safe='')}"
            f"&device_id={quote(issued['device']['device_id'], safe='')}"
        )
        return {**issued, "server_url": base_url, "pair_uri": pair_uri}

    @router.post("/mobile/devices/{device_id}/rotate")
    def rotate_mobile_device(
        device_id: str,
        request: Request,
        body: MobileRotateDeviceRequest | None = None,
    ) -> dict[str, Any]:
        guard = getattr(request.app.state, "access", None)
        if guard is None:
            raise HTTPException(status_code=503, detail="access_control_unavailable")
        rotated = guard.rotate_device_token(
            device_id,
            ttl_days=body.ttl_days if body else None,
            expires_in_sec=body.expires_in_sec if body else None,
        )
        if rotated is None:
            raise HTTPException(status_code=404, detail=f"未找到设备：{device_id!r}")
        base_url = str(request.base_url).rstrip("/")
        pair_uri = (
            f"daewings://pair?server={quote(base_url, safe='')}"
            f"&token={quote(rotated['token'], safe='')}"
            f"&name={quote(rotated['device']['name'], safe='')}"
            f"&device_id={quote(rotated['device']['device_id'], safe='')}"
        )
        return {**rotated, "server_url": base_url, "pair_uri": pair_uri}

    @router.delete("/mobile/devices/{device_id}")
    def revoke_mobile_device(device_id: str, request: Request) -> dict[str, Any]:
        guard = getattr(request.app.state, "access", None)
        if guard is None or not guard.revoke_device(device_id):
            raise HTTPException(status_code=404, detail=f"未找到设备：{device_id!r}")
        return {"revoked": True, "device_id": device_id}

    @router.post("/mobile/share", status_code=201)
    @_guarded
    def ingest_mobile_share(body: MobileShareRequest) -> dict[str, Any]:
        return _dots().handle_mobile_share(
            title=body.title,
            text=body.text,
            url=body.url,
            filename=body.filename,
            content_base64=body.content_base64,
            source_app=body.source_app,
            auto_chat=body.auto_chat,
            mission_id=body.mission_id,
            actor=body.actor,
            client_share_id=body.client_share_id,
        )

    @router.get("/shares")
    @_guarded
    def list_shares(
        limit: int = Query(default=50, ge=1, le=200),
        status: str = Query(default=""),
        query: str = Query(default=""),
    ) -> dict[str, Any]:
        return {"shares": [it.to_dict() for it in _dots().shares.list_shares(limit=limit, processing_status=status, query=query)]}

    @router.get("/proactive/opportunities")
    @_guarded
    def get_proactive_opportunities(
        mission_id: str = Query(default=""),
        message: str = Query(default=""),
        answer: str = Query(default=""),
        limit: int = Query(default=2, ge=0, le=2),
    ) -> dict[str, Any]:
        rt = _dots()
        return {"opportunities": rt.proactive.evaluate_opportunities(rt, mission_id=mission_id, message=message, answer=answer, limit=limit)}

    @router.post("/proactive/actions/accept")
    @_guarded
    def accept_proactive_action(body: ProactiveActionAcceptRequest) -> dict[str, Any]:
        return _dots().accept_proactive_action(
            action_type=body.action_type,
            action_key=body.action_key,
            payload=body.payload,
            actor=body.actor,
        )

    @router.post("/proactive/actions/dismiss")
    @_guarded
    def dismiss_proactive_action(body: ProactiveActionDismissRequest) -> dict[str, Any]:
        return _dots().proactive.dismiss_action(action_key=body.action_key, action_type=body.action_type)

    @router.get("/commitments")
    @_guarded
    def list_commitments(
        status: str = Query(default=""),
        mission_id: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        rt = _dots()
        return {
            "commitments": [c.to_dict() for c in rt.proactive.list_commitments(status=status, mission_id=mission_id, limit=limit)],
            "action_feedback": rt.proactive.list_action_feedback(limit=200),
            "enabled_channels": rt.channels.enabled_channel_names(),
        }

    @router.post("/commitments", status_code=201)
    @_guarded
    def create_commitment(body: CommitmentCreateRequest) -> dict[str, Any]:
        return {
            "commitment": _dots().create_commitment(
                title=body.title,
                due_at=body.due_at,
                checklist=body.checklist,
                reminder_at=body.reminder_at,
                source_ref=body.source_ref,
                source_excerpt=body.source_excerpt,
                mission_id=body.mission_id,
            )
        }

    @router.patch("/commitments/{commitment_id}")
    @_guarded
    def update_commitment(commitment_id: str, body: CommitmentUpdateRequest) -> dict[str, Any]:
        return {
            "commitment": _dots().update_commitment(
                commitment_id,
                status=body.status,
                checklist=body.checklist,
                due_at=body.due_at,
                reminder_at=body.reminder_at,
            )
        }

    @router.get("/commitments/{commitment_id}/ics")
    @_guarded
    def export_commitment_ics(commitment_id: str) -> Response:
        return Response(
            content=_dots().proactive.render_ics(commitment_id),
            media_type="text/calendar; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{commitment_id}.ics"'},
        )

    @router.post("/mobile/notifications", status_code=201)
    @_guarded
    def ingest_mobile_notification(body: MobileNotificationRequest, request: Request) -> dict[str, Any]:
        rt = _dots()
        principal = getattr(request.state, "principal", None)
        effective_device_id = body.device_id.strip()
        if principal is not None and getattr(principal, "kind", "") == "device":
            bound_id = str(principal.subject_id or "").strip()
            if effective_device_id and effective_device_id != bound_id:
                raise HTTPException(status_code=403, detail="device_identity_mismatch")
            effective_device_id = bound_id
        else:
            effective_device_id = effective_device_id or "android-default"
        return rt.mobile.ingest_notification(
            device_id=effective_device_id,
            app_package=body.app_package,
            app_label=body.app_label,
            title=body.title,
            body=body.body,
            posted_at=body.posted_at,
            radar=rt.radar,
        )

    @router.get("/mobile/actions")
    @_guarded
    def list_mobile_actions(status: str = Query(default=""), limit: int = Query(default=40, ge=1, le=200)) -> dict[str, Any]:
        return {
            "actions": _dots().mobile.list_actions(status=status, limit=limit),
            "signature_enforced": _dots().identity.enforced,
        }

    @router.post("/mobile/actions", status_code=201)
    @_guarded
    def queue_mobile_action(body: MobileActionCreateRequest) -> dict[str, Any]:
        return {
            "action": _dots().mobile.queue_action(
                target_app=body.target_app,
                action_kind=body.action_kind,
                payload=body.payload,
                reason=body.reason,
                device_id=body.device_id,
            )
        }

    @router.post("/mobile/actions/{action_id}/approve")
    @_guarded
    def approve_mobile_action(action_id: str, body: MobileActionApproveRequest) -> dict[str, Any]:
        return {
            "action": _dots().approve_mobile_action(
                action_id,
                approved_by=body.approved_by,
                signature=body.signature,
            )
        }

    @router.post("/mobile/actions/{action_id}/reject")
    @_guarded
    def reject_mobile_action(action_id: str, body: MobileActionRejectRequest) -> dict[str, Any]:
        return {"action": _dots().mobile.reject_action(action_id, rejected_by=body.rejected_by, reason=body.reason)}

    @router.post("/mobile/actions/claim")
    @_guarded
    def claim_mobile_actions(body: MobileActionClaimRequest, request: Request) -> dict[str, Any]:
        principal = getattr(request.state, "principal", None)
        effective_device_id = body.device_id.strip()
        if principal is not None and getattr(principal, "kind", "") == "device":
            bound_id = str(principal.subject_id or "").strip()
            if effective_device_id != bound_id:
                raise HTTPException(status_code=403, detail="device_identity_mismatch")
            effective_device_id = bound_id
        return {
            "actions": _dots().mobile.claim_next_actions(
                device_id=effective_device_id,
                limit=body.limit,
                lease_sec=body.lease_sec,
            )
        }

    @router.post("/mobile/actions/{action_id}/result")
    @_guarded
    def report_mobile_action_result(action_id: str, body: MobileActionResultRequest, request: Request) -> dict[str, Any]:
        rt = _dots()
        principal = getattr(request.state, "principal", None)
        effective_device_id = body.device_id.strip()
        if principal is not None and getattr(principal, "kind", "") == "device":
            bound_id = str(principal.subject_id or "").strip()
            if effective_device_id and effective_device_id != bound_id:
                raise HTTPException(status_code=403, detail="device_identity_mismatch")
            existing = rt.mobile.get_action(action_id)
            if existing is not None:
                claimed_by = str(existing.get("claimed_by_device_id") or "").strip()
                target_dev = str(existing.get("device_id") or "").strip()
                if claimed_by and claimed_by != bound_id:
                    raise HTTPException(status_code=403, detail="device_identity_mismatch")
                if not claimed_by and target_dev not in {"", "android-default"} and target_dev != bound_id:
                    raise HTTPException(status_code=403, detail="device_identity_mismatch")
            effective_device_id = bound_id
        return {
            "action": rt.mobile.report_action_result(
                action_id,
                ok=body.ok,
                result_summary=body.result_summary,
                error=body.error,
                claim_token=body.claim_token,
                device_id=effective_device_id,
                attempt_id=body.attempt_id,
                radar=rt.radar,
            )
        }

    @router.post("/mobile/actions/{action_id}/reconcile")
    @_guarded
    def reconcile_mobile_action(action_id: str, body: MobileActionReconcileRequest) -> dict[str, Any]:
        return {
            "action": _dots().reconcile_mobile_action(
                action_id,
                outcome=body.outcome,
                actor=body.actor,
                note=body.note,
                expected_claim_token=body.expected_claim_token,
                signature=body.signature,
            )
        }

    return router
