"""Thin FastAPI JSON + SSE router for the Dots Personal Agent / Harness workbench."""

from __future__ import annotations

import asyncio
import functools
import json
from collections.abc import AsyncIterator, Callable
from contextlib import suppress
from typing import Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from daedalus.application.identity import IdentityRequired
from daedalus.domain.fsm import RUN_TERMINAL
from daedalus.domain.identity import IdentityError
from daedalus.errors import BoundaryViolation, DaedalusError, IllegalTransition
from daedalus.harness.contracts import MemoryLayer, MissionConstraints, TriggerKind, WorkspaceKind
from daedalus.harness.evidence import (
    ExportDraft,
    SourceEvidenceError,
    export_draft_deliverable,
    extract_source_snippet,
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
    thinking_effort: Literal["low", "medium", "high"] | None = None
    role_preset: str = Field(default="general", min_length=1, max_length=48)
    enabled_capabilities: list[str] | None = None
    record_memory: bool | None = None
    save_preference: bool = False
    preference_rule: str = Field(default="", max_length=600)


class SourceFileUpload(BaseModel):
    name: str = Field(default="", max_length=160)
    filename: str = Field(default="", max_length=160)
    content: str | None = Field(default=None)
    content_base64: str | None = Field(default=None)


class IngestSourcesRequest(BaseModel):
    files: list[SourceFileUpload] | None = list_field(default=None, max_items=20)
    name: str = Field(default="", max_length=160)
    filename: str = Field(default="", max_length=160)
    content: str | None = Field(default=None)
    content_base64: str | None = Field(default=None)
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
    expected_draft_sha256: str = Field(min_length=1, max_length=128)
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
    signature: str = Field(default="", max_length=256)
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
        data = mission.to_dict()
        return {"mission": data, "mission_id": mission.mission_id}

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
        from daedalus.harness.share_service import ingest_source_files_extended

        raw_items: list[SourceFileUpload]
        if body.files is not None:
            raw_items = list(body.files)
        elif (body.name or body.filename).strip():
            raw_items = [
                SourceFileUpload(
                    name=body.name,
                    filename=body.filename,
                    content=body.content,
                    content_base64=body.content_base64,
                )
            ]
        else:
            raise SourceEvidenceError("请至少提供一个素材文件")

        if not raw_items:
            raise SourceEvidenceError("请至少提供一个素材文件")

        normalized_files: list[dict[str, Any]] = []
        for f in raw_items:
            resolved_name = (f.name or f.filename).strip()
            if not resolved_name:
                raise SourceEvidenceError("素材文件名不能为空")
            b64_val = f.content_base64 or ""
            if f.content is None and not b64_val.strip():
                raise SourceEvidenceError(f"素材 {resolved_name!r} 必须提供 content 或 content_base64")
            normalized_files.append(
                {
                    "name": resolved_name,
                    "content": f.content if f.content is not None else "",
                    "content_base64": b64_val,
                }
            )

        return ingest_source_files_extended(
            _dots(),
            mission_id,
            normalized_files,
            actor=body.actor,
        )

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
        keep_open: bool = Query(default=False),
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
                current = None if keep_open else dots.missions.get_mission(mission_id)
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

    def _verify_owner_signature_if_enforced(
        rt: DotsRuntime,
        *,
        actor: str,
        subject: str,
        signature: str,
        purpose: str,
        alt_subjects: tuple[str, ...] = (),
    ) -> None:
        if not rt.identity.enforced:
            return
        from daedalus.domain.spec import RiskLevel

        clean_actor = str(actor or "").strip()
        if not clean_actor:
            raise HTTPException(status_code=403, detail="owner_identity_required")
        clean_sig = str(signature or "").strip()
        if not clean_sig:
            raise HTTPException(status_code=403, detail="owner_signature_required")
        candidates = [s for s in (subject, *alt_subjects) if str(s or "").strip()]
        last_err: Exception | None = None
        for cand_subject in candidates:
            try:
                rt.identity.authorise(
                    approved_by=clean_actor,
                    risk=RiskLevel.HIGH,
                    spec_digest=cand_subject,
                    signature=clean_sig,
                )
                return
            except Exception as err:  # noqa: BLE001
                last_err = err
        raise HTTPException(status_code=403, detail=f"owner_verification_failed ({purpose}): {last_err}") from last_err

    @router.post("/approvals/batch/approve")
    @_guarded
    def batch_approve_actions(body: dict[str, Any]) -> dict[str, Any]:
        rt = _dots()
        items = list(body.get("items") or [])
        manifest_digest = str(body.get("manifest_digest") or "").strip()
        approved_by = str(body.get("approved_by") or "").strip()
        signature = str(body.get("signature") or "").strip()
        confirm_restored = bool(body.get("confirm_restored", False))
        _verify_owner_signature_if_enforced(
            rt,
            actor=approved_by,
            subject=f"batch_approve:{manifest_digest}",
            alt_subjects=(manifest_digest,),
            signature=signature,
            purpose="batch_approve",
        )
        try:
            records = rt.outbox.batch_approve(
                items,
                manifest_digest=manifest_digest,
                approved_by=approved_by,
                confirm_restored=confirm_restored,
                instance_id=rt.instance_id,
            )
        except OutboxError as err:
            raise HTTPException(status_code=409, detail=str(err)) from err
        return {
            "manifest_digest": manifest_digest,
            "approved_count": len(records),
            "records": [rt._describe_outbox_record(r) for r in records],
        }

    @router.post("/approvals/batch/reject")
    @_guarded
    def batch_reject_actions(body: dict[str, Any]) -> dict[str, Any]:
        rt = _dots()
        items = list(body.get("items") or [])
        manifest_digest = str(body.get("manifest_digest") or "").strip()
        rejected_by = str(body.get("rejected_by") or "").strip()
        signature = str(body.get("signature") or "").strip()
        reason = str(body.get("reason") or "rejected_by_operator")
        _verify_owner_signature_if_enforced(
            rt,
            actor=rejected_by,
            subject=f"batch_reject:{manifest_digest}",
            alt_subjects=(manifest_digest,),
            signature=signature,
            purpose="batch_reject",
        )
        try:
            records = rt.outbox.batch_reject(
                items,
                manifest_digest=manifest_digest,
                rejected_by=rejected_by,
                reason=reason,
            )
        except OutboxError as err:
            raise HTTPException(status_code=409, detail=str(err)) from err
        return {
            "manifest_digest": manifest_digest,
            "rejected_count": len(records),
            "records": [rt._describe_outbox_record(r) for r in records],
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
        return _dots().reject_outbox(outbox_id, rejected_by=body.rejected_by, reason=body.reason, signature=body.signature)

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
        clean_scope = str(body.scope or "global").strip()
        clean_ref = str(body.source_ref or "console").strip()
        low_scope = clean_scope.lower()
        if low_scope in {"demo_nebula", "demo_sandbox"} or low_scope.startswith("mission:demo_"):
            raise HTTPException(status_code=422, detail="reserved demo memory scope cannot be written via /api/dots/memories")
        if clean_ref.lower().startswith(("demo_nebula:", "demo_sandbox:")):
            raise HTTPException(status_code=422, detail="reserved demo source_ref prefix is forbidden on user memories")
        return _dots().save_memory(
            layer=body.layer,
            content=body.content,
            scope=clean_scope or "global",
            memory_key=body.memory_key,
            importance=body.importance,
            pinned=body.pinned,
            confirmed_by=body.confirmed_by,
            tainted=body.tainted,
            source_ref=clean_ref or "console",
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
        mission = dots.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        ws_root = dots._mission_workspace_dir(mission_id)
        writable_paths = tuple(mission.constraints.writable_paths) if mission.constraints.writable_paths else ()
        # Authorize, read, and scan ONE immutable in-memory snapshot BEFORE computing truth_seal or rendering.
        try:
            draft = ExportDraft(
                ws_root,
                body.path,
                writable_paths=writable_paths,
                strip_citations=body.strip_citations,
                bundle=(body.format == "zip"),
            )
            seal = dots.verifier.compute_truth_seal(
                mission_id,
                draft_path=draft.path,
                workspace_root=ws_root,
                export_draft=draft,
            )
            commitments = [c.to_dict() for c in dots.proactive.list_commitments(mission_id=mission_id, limit=50)]
            payload, media_type, filename = export_draft_deliverable(
                ws_root,
                draft.path,
                body.format,
                strip_citations=body.strip_citations,
                truth_seal=seal,
                commitments=commitments,
                writable_paths=writable_paths,
                export_draft=draft,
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
        from daedalus.harness.loop import run_redteam_review

        dots = _dots()
        mission = dots.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")

        def publish(event: dict[str, Any]) -> None:
            # Keep excerpts and suggested edits in the response, not in the audit log.
            event_type = event.pop("type")
            if "findings" in event:
                event["finding_count"] = len(event.pop("findings"))
            dots.events.publish(mission_id, event_type, event)

        try:
            review = run_redteam_review(
                workspace=dots._mission_workspace_dir(mission_id),
                draft_path=body.draft_path,
                mission_id=mission_id,
                focus=body.focus,
                max_tokens=body.max_tokens,
                model_factory=dots._model_factory,
                constraints=mission.constraints,
                blob_store=dots.blob_store,
                allowed_blobs=dots._mission_authorized_blobs(mission_id),
                on_event=publish,
            )
        except FileNotFoundError as error:
            raise DotsFileNotFound(f"draft file not found: {body.draft_path!r}") from error
        return review.to_dict()

    @router.post("/missions/{mission_id}/redteam/apply")
    @_guarded
    def apply_mission_redteam_patches(mission_id: str, body: RedTeamApplyRequest) -> dict[str, Any]:
        from daedalus.harness.loop import RedTeamPatch, RedTeamPatchConflictError, apply_redteam_patches
        from daedalus.harness.tools.filesystem import SnapshotLedger
        from daedalus.harness.workspace import LocalDirWorkspace

        dots = _dots()
        dots._ensure_workspace_writer_ownership()
        mission = dots.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        constraints = mission.constraints
        if constraints.allowed_tools and "fs_write" not in constraints.allowed_tools:
            raise BoundaryViolation("mission does not authorize draft writes")
        ws = LocalDirWorkspace(
            dots._mission_workspace_dir(mission_id),
            blob_store=dots.blob_store,
            writable_globs=constraints.writable_paths or ("drafts/**",),
        )
        ledger = SnapshotLedger(persist_path=dots._mission_snapshots_path(mission_id))
        try:
            with dots._blob_gc_lock:
                result = apply_redteam_patches(
                    workspace=ws,
                    draft_path=body.draft_path,
                    expected_draft_sha256=body.expected_draft_sha256,
                    patches=[RedTeamPatch(p.target_text, p.replacement_text) for p in body.patches],
                    on_snapshot=ledger.record,
                )
        except RedTeamPatchConflictError as error:
            raise HTTPException(status_code=409, detail=error.message) from error
        except FileNotFoundError as error:
            raise DotsFileNotFound(f"draft file not found: {body.draft_path!r}") from error

        payload = result.to_dict()
        dots.events.publish(mission_id, "redteam_patches_applied", {"actor": body.actor, **payload}, actor=body.actor)
        return payload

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

    # ------------------------------------------------------------------ Phase 2 routes (Spec v2 Appendix A)
    def _resolve_real_tool_risk(rt: DotsRuntime, tool_name: str, mission_id: str = "") -> str | None:
        from daedalus.harness.standing_grants import is_tool_permanently_forbidden
        from daedalus.harness.tools.browser import register_browser_tools
        from daedalus.harness.tools.filesystem import register_filesystem_tools
        from daedalus.harness.tools.registry import ToolRegistry
        from daedalus.harness.tools.shell import register_shell_tool
        from daedalus.harness.tools.sources import register_source_tools
        from daedalus.harness.tools.web import register_web_fetch_tool
        from daedalus.harness.workspace import LocalDirWorkspace

        clean_name = str(tool_name or "").strip()
        if not clean_name:
            return None
        if is_tool_permanently_forbidden(clean_name, ""):
            return "privileged_irreversible"
        temp_reg = ToolRegistry()
        ws = None
        with suppress(Exception):
            ws = LocalDirWorkspace(rt.workspace_root, blob_store=rt.blob_store)
        if ws is not None:
            with suppress(Exception):
                register_filesystem_tools(temp_reg, ws)
            with suppress(Exception):
                register_source_tools(temp_reg, ws)
            with suppress(Exception):
                register_shell_tool(temp_reg, ws)
        with suppress(Exception):
            register_web_fetch_tool(temp_reg)
        with suppress(Exception):
            register_browser_tools(temp_reg, connectors=rt.connectors)
        with suppress(Exception):
            rt.mcp_hub.register_enabled_tools(temp_reg, allowed_tools=())
        with rt._lock:
            plugins = list(rt._tool_plugins)
        if plugins:
            target_mission = None
            with suppress(Exception):
                target_mission = rt.missions.get_mission(mission_id) if mission_id else None
                if target_mission is None:
                    recent = rt.missions.list_missions(limit=1)
                    target_mission = recent[0] if recent else None
            for reg_fn in plugins:
                with suppress(Exception):
                    reg_fn(temp_reg, target_mission)
        entry = temp_reg.get(clean_name)
        if entry is None:
            return None
        return entry.spec.risk_level.value

    def _load_channel_secret(rt: DotsRuntime, channel: str) -> str:
        import os

        for env_key in (
            f"DAEDALUS_CHANNEL_SECRET_{channel.upper()}",
            "DAEDALUS_CHANNEL_SECRET",
            "DAEDALUS_DOTS_WEBHOOK_SECRET",
        ):
            env_val = os.environ.get(env_key, "").strip()
            if env_val:
                return env_val
        sec_path = rt.workspace_root / ".service" / "webhook_secrets.json"
        if sec_path.is_file() and not sec_path.is_symlink():
            try:
                data = json.loads(sec_path.read_text(encoding="utf-8") or "{}")
                if isinstance(data, dict):
                    val = str(data.get(channel) or data.get("default") or "").strip()
                    if val:
                        return val
            except (OSError, ValueError):
                pass
        with suppress(Exception):
            for ch in getattr(rt.channels, "_channels", ()) or ():
                if str(getattr(ch, "name", "")).lower() == channel.lower():
                    resolver = getattr(ch, "_resolve_secret", None)
                    val = str(resolver() if callable(resolver) else getattr(ch, "_signing_secret", "") or "").strip()
                    if val:
                        return val
        return ""

    # --- A.2: 3-state reconcile (batch approve/reject registered above `{outbox_id}` routes) ---
    @router.post("/approvals/{outbox_id}/reconcile")
    @_guarded
    def reconcile_outbox_action(outbox_id: str, body: dict[str, Any]) -> dict[str, Any]:
        rt = _dots()
        outcome = str(body.get("outcome") or "").strip().upper()
        actor = str(body.get("actor") or "").strip()
        note = str(body.get("note") or "")
        signature = str(body.get("signature") or "").strip()
        confirm_restored = bool(body.get("confirm_restored", False))
        _verify_owner_signature_if_enforced(
            rt,
            actor=actor,
            subject=f"reconcile:{outbox_id}:{outcome}",
            signature=signature,
            purpose="reconcile_outbox",
        )
        try:
            rec = rt.outbox.reconcile_outcome(
                outbox_id,
                outcome=outcome,
                actor=actor,
                note=note,
                confirm_restored=confirm_restored,
            )
        except OutboxError as err:
            code = 422 if "invalid reconcile outcome" in str(err) else 409
            raise HTTPException(status_code=code, detail=str(err)) from err
        return {
            "record": rt._describe_outbox_record(rec),
            "reconciled_outcome": outcome,
        }

    # --- A.3: Quiet Hours ---
    @router.get("/security/quiet-hours")
    @_guarded
    def get_quiet_hours(profile_id: str = Query(default="default")) -> dict[str, Any]:
        from daedalus.infrastructure.keychain import QuietHoursPolicy

        rt = _dots()
        prof = str(profile_id or "default").strip() or "default"
        row = rt.store.connection.execute(
            "SELECT value FROM harness_meta WHERE key = ?",
            (f"quiet_hours:{prof}",),
        ).fetchone()
        if row is None:
            return {"quiet_hours": QuietHoursPolicy(profile_id=prof).to_dict()}
        try:
            data = json.loads(str(row[0] or "{}"))
            return {"quiet_hours": QuietHoursPolicy.from_dict({**data, "profile_id": prof}).to_dict()}
        except ValueError:
            return {"quiet_hours": QuietHoursPolicy(profile_id=prof).to_dict()}

    @router.put("/security/quiet-hours")
    @_guarded
    def put_quiet_hours(body: dict[str, Any], profile_id: str = Query(default="")) -> dict[str, Any]:
        from daedalus.infrastructure.keychain import QuietHoursPolicy

        rt = _dots()
        payload = dict(body or {})
        if not str(payload.get("profile_id") or "").strip() and str(profile_id or "").strip():
            payload["profile_id"] = str(profile_id).strip()
        try:
            policy = QuietHoursPolicy.from_dict(payload)
        except ValueError as err:
            raise HTTPException(status_code=422, detail=str(err)) from err
        data = policy.to_dict()
        with rt.store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO harness_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (f"quiet_hours:{policy.profile_id}", json.dumps(data, ensure_ascii=False, sort_keys=True)),
            )
        return {"quiet_hours": data}

    # --- A.4: Custom Redaction Rules (additive only, ReDoS guarded, persisted) ---
    @router.get("/security/redaction-rules")
    @_guarded
    def get_redaction_rules(profile_id: str = Query(default="default")) -> dict[str, Any]:
        from daedalus.infrastructure.redact import list_redaction_rules

        rules = list_redaction_rules(profile_id=profile_id, include_builtin=True)
        builtin_count = sum(1 for r in rules if r.get("builtin"))
        custom_count = len(rules) - builtin_count
        return {"rules": rules, "builtin_count": builtin_count, "custom_count": custom_count}

    @router.post("/security/redaction-rules", status_code=201)
    @_guarded
    def create_redaction_rule(body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.domain.ids import utc_now
        from daedalus.infrastructure.redact import BUILTIN_REDACTION_RULE_IDS, register_custom_redaction_rule

        rt = _dots()
        rule_id = str(body.get("rule_id") or "").strip()
        pattern = str(body.get("pattern") or "")
        label = str(body.get("label") or "")
        profile_id = str(body.get("profile_id") or "default").strip() or "default"
        if rule_id in BUILTIN_REDACTION_RULE_IDS or rule_id.lower() in BUILTIN_REDACTION_RULE_IDS:
            raise HTTPException(status_code=403, detail="builtin_redaction_rule_immutable")
        if body.get("enabled") is False or body.get("disable_builtin"):
            raise HTTPException(status_code=403, detail="builtin_redaction_rule_immutable")
        try:
            rule = register_custom_redaction_rule(rule_id, pattern, label=label, profile_id=profile_id)
        except ValueError as err:
            if "builtin_redaction_rule_immutable" in str(err):
                raise HTTPException(status_code=403, detail=str(err)) from err
            raise HTTPException(status_code=422, detail=str(err)) from err
        now = utc_now()
        with rt.store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO custom_redaction_rules (rule_id, profile_id, pattern, label, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(profile_id, rule_id) DO UPDATE SET
                    pattern = excluded.pattern, label = excluded.label, enabled = 1, updated_at = excluded.updated_at
                """,
                (rule["rule_id"], rule["profile_id"], rule["pattern"], rule["label"], now, now),
            )
        return {"rule": rule}

    @router.delete("/security/redaction-rules/{rule_id}")
    @_guarded
    def delete_redaction_rule(rule_id: str, profile_id: str = Query(default="default")) -> dict[str, Any]:
        from daedalus.infrastructure.redact import BUILTIN_REDACTION_RULE_IDS, unregister_custom_redaction_rule

        rt = _dots()
        if str(rule_id or "").strip() in BUILTIN_REDACTION_RULE_IDS or str(rule_id or "").strip().lower() in BUILTIN_REDACTION_RULE_IDS:
            raise HTTPException(status_code=403, detail="builtin_redaction_rule_immutable")
        prof = str(profile_id or "default").strip() or "default"
        removed_mem = unregister_custom_redaction_rule(rule_id, profile_id=prof)
        with rt.store.transaction() as connection:
            cur = connection.execute(
                "DELETE FROM custom_redaction_rules WHERE profile_id = ? AND rule_id = ?",
                (prof, str(rule_id).strip()),
            )
            removed_db = cur.rowcount > 0
        if not (removed_mem or removed_db):
            raise HTTPException(status_code=404, detail=f"unknown custom redaction rule: {rule_id}")
        return {"deleted": True, "rule_id": str(rule_id).strip()}

    # --- A.5: StandingGrant Trust Contract ---
    @router.get("/trust/grants")
    @_guarded
    def list_standing_grants(
        mission_id: str = Query(default=""),
        status: str = Query(default=""),
    ) -> dict[str, Any]:
        grants = _dots().standing_grants.list_grants(mission_id=mission_id, status=status)
        return {"grants": [g.to_dict() for g in grants]}

    @router.post("/trust/grants", status_code=201)
    @_guarded
    def issue_standing_grant(body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.standing_grants import StandingGrantError, is_tool_permanently_forbidden

        rt = _dots()
        tool_name = str(body.get("tool_name") or "").strip()
        mission_id = str(body.get("mission_id") or "").strip()
        arg_scope = body.get("arg_scope") if isinstance(body.get("arg_scope"), dict) else {}
        raw_uses = body.get("max_uses", 1)
        if isinstance(raw_uses, bool):
            raise HTTPException(status_code=422, detail="max_uses must be an integer >= 1")
        try:
            max_uses = int(raw_uses)
        except (TypeError, ValueError) as err:
            raise HTTPException(status_code=422, detail="max_uses must be an integer >= 1") from err
        expires_at = str(body.get("expires_at") or "").strip()
        issued_by = str(body.get("issued_by") or "").strip()
        signature = str(body.get("signature") or "").strip()
        from daedalus.domain.canonical import digest_of

        _verify_owner_signature_if_enforced(
            rt,
            actor=issued_by,
            subject=f"standing_grant:issue:{tool_name}:{mission_id}:{max_uses}:{expires_at}:{digest_of(arg_scope)}",
            signature=signature,
            purpose="issue_standing_grant",
        )
        # Authoritative risk lookup from ToolRegistry — NEVER trust client payload["risk_level"]!
        real_risk = _resolve_real_tool_risk(rt, tool_name, mission_id=mission_id)
        if real_risk is None:
            raise HTTPException(status_code=422, detail=f"unknown or unregistered tool {tool_name!r}")
        if is_tool_permanently_forbidden(tool_name, real_risk):
            raise HTTPException(status_code=403, detail=f"tool {tool_name!r} (risk={real_risk}) is permanently forbidden from StandingGrant")
        try:
            grant = rt.standing_grants.issue(
                tool_name=tool_name,
                risk_level=real_risk,
                issued_by=issued_by,
                max_uses=max_uses,
                expires_at=expires_at,
                mission_id=mission_id,
                arg_scope=arg_scope,
            )
        except StandingGrantError as err:
            msg = str(err)
            code = 403 if "forbidden" in msg else 422
            raise HTTPException(status_code=code, detail=msg) from err
        return {"grant": grant.to_dict()}

    @router.post("/trust/grants/{grant_id}/revoke")
    @_guarded
    def revoke_standing_grant(grant_id: str, body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.standing_grants import StandingGrantError

        rt = _dots()
        actor = str(body.get("actor") or "").strip()
        reason = str(body.get("reason") or "operator_revoked")
        signature = str(body.get("signature") or "").strip()
        _verify_owner_signature_if_enforced(
            rt,
            actor=actor,
            subject=f"standing_grant:revoke:{grant_id}",
            signature=signature,
            purpose="revoke_standing_grant",
        )
        try:
            grant = rt.standing_grants.revoke(grant_id, actor=actor or "owner", reason=reason)
        except StandingGrantError as err:
            raise HTTPException(status_code=404, detail=str(err)) from err
        return {"grant": grant.to_dict()}

    # --- A.7: Channel HMAC Replay-Protected Callback & Logs ---
    @router.post("/channels/{channel}/callback")
    async def channel_callback(channel: str, request: Request) -> dict[str, Any]:
        from daedalus.harness.channels.adapters import (
            CallbackAuthError,
            CallbackReplayError,
            record_channel_delivery_log,
            verify_callback_request,
        )
        from daedalus.harness.policy import wrap_tainted_output

        rt = _dots()
        raw_body = await request.body()
        ts = str(request.headers.get("X-Dots-Timestamp") or "").strip()
        nonce = str(request.headers.get("X-Dots-Nonce") or "").strip()
        sig = str(request.headers.get("X-Dots-Signature") or "").strip()
        secret = _load_channel_secret(rt, channel)
        try:
            verify_callback_request(
                secret=secret,
                timestamp=ts,
                nonce=nonce,
                signature=sig,
                raw_body=raw_body,
                store=rt.store,
                channel=channel,
            )
        except CallbackAuthError as err:
            raise HTTPException(status_code=401, detail=str(err)) from err
        except CallbackReplayError as err:
            raise HTTPException(status_code=409, detail=str(err)) from err

        try:
            payload = json.loads(raw_body.decode("utf-8") or "{}")
        except ValueError as err:
            raise HTTPException(status_code=422, detail="invalid callback JSON") from err
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="callback JSON must be an object")

        action = str(payload.get("action") or "comment").strip().lower()
        outbox_id = str(payload.get("outbox_id") or "").strip()
        exp_digest = str(payload.get("expected_args_digest") or "").strip()
        actor = str(payload.get("actor") or f"channel:{channel}").strip()
        free_text = str(payload.get("note") or payload.get("text") or "")
        wrapped_note = wrap_tainted_output(f"channel:{channel}", free_text)

        approval_result: dict[str, Any] | None = None
        if action in {"approve", "reject"} and outbox_id:
            if not exp_digest:
                raise HTTPException(status_code=422, detail="expected_args_digest required for callback approval action")
            rec = rt.outbox.get(outbox_id)
            if rec is None:
                raise HTTPException(status_code=404, detail=f"unknown outbox intent: {outbox_id}")
            if rec.args_digest != exp_digest:
                raise HTTPException(status_code=409, detail="callback expected_args_digest mismatch")
            if action == "approve" and rec.error.startswith("restored_from_backup:") and not payload.get("confirm_restored"):
                raise HTTPException(status_code=409, detail="restored_from_backup requires explicit confirm_restored")
            try:
                if action == "approve":
                    updated = rt.outbox.approve_and_claim(
                        outbox_id,
                        approval_id=f"cb_{nonce[:20]}",
                        expected_args_digest=exp_digest,
                        actor=actor,
                        instance_id=rt.instance_id,
                    )
                else:
                    updated = rt.outbox.reject(outbox_id, reason=free_text or "rejected_via_channel", actor=actor)
                approval_result = rt._describe_outbox_record(updated)
            except OutboxError as err:
                raise HTTPException(status_code=409, detail=str(err)) from err

        record_channel_delivery_log(
            rt.store,
            channel=channel,
            direction="inbound",
            status="ok",
            summary=f"{action} {outbox_id}".strip(),
            tainted=True,
            metadata={"nonce": nonce, "action": action, "outbox_id": outbox_id},
        )
        return {
            "ok": True,
            "channel": channel,
            "nonce": nonce,
            "tainted": True,
            "wrapped_note": wrapped_note,
            "approval_result": approval_result,
        }

    @router.get("/channels/logs")
    @_guarded
    def get_channel_logs(
        channel: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        from daedalus.harness.channels.adapters import list_channel_delivery_logs

        return {"logs": list_channel_delivery_logs(_dots().store, channel=channel, limit=limit)}

    # --- A.9: Recipes trace alchemy, baseline ledger & zero-secret capsules ---
    @router.post("/recipes/from-trace", status_code=201)
    @_guarded
    def create_recipe_from_trace(body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.recipes import extract_recipe_from_trace

        mission_id = str(body.get("mission_id") or "").strip()
        if not mission_id:
            raise HTTPException(status_code=422, detail="mission_id is required")
        return extract_recipe_from_trace(
            _dots().store,
            mission_id,
            name=str(body.get("name") or ""),
            recipe_id=str(body.get("recipe_id") or ""),
        )

    @router.get("/recipes/{recipe_id}/baseline")
    @_guarded
    def get_recipe_baseline(recipe_id: str) -> dict[str, Any]:
        from daedalus.harness.recipes import RecipeBaselineLedger

        return {
            "recipe_id": recipe_id,
            "baseline": RecipeBaselineLedger(_dots().store).get_last_verified(recipe_id),
        }

    @router.get("/recipes/{recipe_id}/capsule")
    @_guarded
    def export_recipe_capsule_route(recipe_id: str) -> dict[str, Any]:
        from daedalus.harness.recipes import export_recipe_capsule
        from daedalus.infrastructure.redact import registered_secret_values

        rt = _dots()
        recipe = rt.recipes.get_recipe(recipe_id)
        if recipe is None:
            raise HTTPException(status_code=404, detail=f"unknown recipe {recipe_id!r}")
        extra_secrets: list[str] = list(registered_secret_values())
        try:
            for conn_meta in rt.connectors.list_connectors():
                cid = str(conn_meta.get("connector_id") or conn_meta.get("id") or "")
                if not cid:
                    continue
                secret_val = ""
                if hasattr(rt.connectors, "resolve_secret"):
                    secret_val = str(rt.connectors.resolve_secret(cid) or "")
                else:
                    spec = rt.connectors.get(cid)
                    if spec is not None and hasattr(rt.connectors, "_read_secret_raw"):
                        with suppress(Exception):
                            secret_val = str(rt.connectors._read_secret_raw(spec) or "")
                if secret_val:
                    extra_secrets.append(secret_val)
        except Exception:  # noqa: BLE001
            pass
        try:
            capsule = export_recipe_capsule(recipe, extra_secrets=extra_secrets)
        except (RecipeError, SecretInPayload, ValueError) as err:
            raise HTTPException(status_code=422, detail=str(err)) from err
        return {"capsule": capsule}

    @router.post("/recipes/capsules/import", status_code=201)
    @_guarded
    def import_recipe_capsule_route(body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.recipes import import_recipe_capsule

        raw_capsule = body.get("capsule")
        try:
            wf = import_recipe_capsule(raw_capsule, catalog=_dots().recipes)
        except (RecipeError, SecretInPayload, ValueError) as err:
            raise HTTPException(status_code=422, detail=str(err)) from err
        return {"recipe": wf.to_dict(), "imported": True}

    # --- A.10: Edit-Diff Tamer ---
    @router.get("/memory/edit-diffs")
    @_guarded
    def list_edit_diffs(status: str = Query(default="")) -> dict[str, Any]:
        from daedalus.harness.memory_auto import EditDiffTamer

        rt = _dots()
        return {"candidates": EditDiffTamer(rt.store, rt.memory).list_candidates(status=status)}

    @router.post("/memory/edit-diffs", status_code=201)
    @_guarded
    def create_edit_diff(body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.memory_auto import EditDiffTamer

        rt = _dots()
        try:
            cand = EditDiffTamer(rt.store, rt.memory).record_edit_diff(
                mission_id=str(body.get("mission_id") or ""),
                topic_key=str(body.get("topic_key") or ""),
                before_text=str(body.get("before_text") or ""),
                after_text=str(body.get("after_text") or ""),
                extracted_rule=str(body.get("extracted_rule") or ""),
                tainted=bool(body.get("tainted", False)),
                draft_path=str(body.get("draft_path") or ""),
            )
        except ValueError as err:
            raise HTTPException(status_code=422, detail=str(err)) from err
        return {"candidate": cand}

    @router.post("/memory/edit-diffs/{candidate_id}/confirm")
    @_guarded
    def confirm_edit_diff(candidate_id: str, body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.memory_auto import EditDiffTamer

        rt = _dots()
        try:
            return EditDiffTamer(rt.store, rt.memory).confirm_candidate(
                candidate_id,
                confirmed_by=str(body.get("confirmed_by") or ""),
            )
        except ValueError as err:
            raise HTTPException(status_code=422, detail=str(err)) from err

    @router.post("/memory/edit-diffs/{candidate_id}/reject")
    @_guarded
    def reject_edit_diff(candidate_id: str, body: dict[str, Any]) -> dict[str, Any]:
        from daedalus.harness.memory_auto import EditDiffTamer

        rt = _dots()
        try:
            cand = EditDiffTamer(rt.store, rt.memory).reject_candidate(
                candidate_id,
                actor=str(body.get("actor") or "owner"),
                reason=str(body.get("reason") or ""),
            )
        except ValueError as err:
            raise HTTPException(status_code=422, detail=str(err)) from err
        return {"candidate": cand}

    # --- A.11: Memory Nebula 2.0 ---
    @router.get("/memories/nebula/dossiers")
    @_guarded
    def get_nebula_dossiers() -> dict[str, Any]:
        from daedalus.harness.memory_nebula import build_living_dossiers

        return {"dossiers": build_living_dossiers(_dots().memory, include_tainted=False)}

    @router.get("/memories/nebula/conflicts")
    @_guarded
    def get_nebula_conflicts() -> dict[str, Any]:
        from daedalus.harness.memory_nebula import detect_decision_conflicts

        rt = _dots()
        return {"conflicts": detect_decision_conflicts(rt.memory, store=rt.store)}

    @router.get("/memories/nebula/timeline")
    @_guarded
    def get_nebula_timeline(days: int = Query(default=30, ge=1, le=365)) -> dict[str, Any]:
        from daedalus.harness.memory_nebula import build_nebula_timeline

        return build_nebula_timeline(_dots().memory, days=days)

    @router.get("/memories/nebula/card-data")
    @_guarded
    def get_nebula_card_data(
        width: int = Query(default=2048, ge=1),
        height: int = Query(default=1152, ge=1),
        title: str = Query(default="Dae-Wings Memory Nebula"),
    ) -> dict[str, Any]:
        from daedalus.harness.memory_nebula import build_sanitized_card_data

        return build_sanitized_card_data(_dots().memory, width=width, height=height, title=title)

    return router
