"""Thin FastAPI JSON + SSE router for the Dots Personal Agent / Harness workbench.

Business logic stays strictly inside `daedalus.harness.runtime.DotsRuntime`; this
module performs request schema validation, error-to-HTTP-status mapping, and SSE
wire formatting over `MissionEventBus`.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any, Literal

from urllib.parse import quote
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from daedalus.service._pydantic_compat import list_field

from daedalus.application.identity import IdentityRequired
from daedalus.domain.fsm import RUN_TERMINAL
from daedalus.domain.identity import IdentityError
from daedalus.errors import BoundaryViolation, DaedalusError, IllegalTransition
from daedalus.harness.contracts import (
    MemoryLayer,
    MissionConstraints,
    TriggerKind,
    WorkspaceKind,
)
from daedalus.harness.evidence import SourceEvidenceError
from daedalus.harness.handoff import DailyBudgetExhausted, HandoffDriftError, HandoffError
from daedalus.harness.memory import MemoryError as HarnessMemoryError
from daedalus.harness.memory import MemoryPoisoningBlocked
from daedalus.harness.mobile_bridge import MobileBridgeError, MobileConflictError, MobileNotFoundError
from daedalus.harness.outbox import OutboxError
from daedalus.harness.proactive_actions import ProactiveActionError
from daedalus.harness.radar import RadarError, RadarNotFoundError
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


class IngestSourcesRequest(BaseModel):
    files: list[SourceFileUpload] = list_field(min_items=1, max_items=20)
    actor: str = Field(default="user", min_length=1, max_length=80)


class SteerRequest(BaseModel):
    instruction: str = Field(min_length=1, max_length=1000)
    actor: str = Field(default="owner", min_length=1, max_length=80)
    updated_constraints: ConstraintsPayload | None = None


class LifecycleActionRequest(BaseModel):
    actor: str = Field(default="owner", min_length=1, max_length=80)
    reason: str = Field(default="operator_requested", max_length=240)


class ApproveOutboxRequest(BaseModel):
    approved_by: str = Field(min_length=1, max_length=80)
    signature: str = Field(default="", max_length=256)
    expected_args_digest: str = Field(default="", max_length=128)
    auto_resume: bool = True
    wait: bool = False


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
    data_sources: list[str] = Field(default_factory=list, max_length=16)
    output_path: str = Field(default="", max_length=240)
    completion_criteria: str = Field(default="", max_length=400)
    notify_mode: str = Field(default="", max_length=24)
    token_budget: int = Field(default=0, ge=0, le=10_000_000)


class WebhookFireRequest(BaseModel):
    payload: dict[str, Any] = Field(default_factory=dict)
    dedup_key: str = Field(default="", max_length=128)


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
    deliverables: list[str] = Field(default_factory=list, max_length=12)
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
    capabilities: list[str] = Field(
        default_factory=lambda: ["share", "notifications", "bubble", "accessibility"]
    )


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
    device_id: str = Field(default="android-default", max_length=64)
    app_package: str = Field(min_length=1, max_length=120)
    app_label: str = Field(default="", max_length=48)
    title: str = Field(default="", max_length=160)
    body: str = Field(default="", max_length=400)
    posted_at: str = Field(default="", max_length=48)


class MobileActionCreateRequest(BaseModel):
    device_id: str = Field(default="android-default", max_length=64)
    target_app: str = Field(min_length=1, max_length=80)
    action_kind: Literal[
        "open_app",
        "share_text",
        "tap_text",
        "input_text",
        "scroll",
        "global_back",
        "read_screen_summary",
    ]
    payload: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=200)


class MobileActionApproveRequest(BaseModel):
    approved_by: str = Field(default="owner", min_length=1, max_length=60)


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
    checklist: list[str] = Field(default_factory=list, max_length=16)
    reminder_at: str = Field(default="", max_length=64)
    source_ref: str = Field(default="", max_length=240)
    source_excerpt: str = Field(default="", max_length=400)
    mission_id: str = Field(default="", max_length=120)


class CommitmentUpdateRequest(BaseModel):
    status: Literal["pending", "completed", "dismissed"] | None = None
    checklist: list[str] | None = Field(default=None, max_length=16)
    due_at: str | None = Field(default=None, max_length=64)
    reminder_at: str | None = Field(default=None, max_length=64)


def _raise_http(error: Exception) -> None:
    if isinstance(
        error,
        (DotsMissionNotFound, DotsApprovalNotFound, DotsFileNotFound, RadarNotFoundError, MobileNotFoundError),
    ):
        raise HTTPException(status_code=404, detail=str(error)) from error
    if isinstance(
        error,
        (IdentityError, IdentityRequired, MemoryPoisoningBlocked, ConnectorScopeDenied),
    ):
        raise HTTPException(status_code=403, detail=str(error)) from error
    if isinstance(
        error,
        (OutboxError, HandoffDriftError, DailyBudgetExhausted, IllegalTransition, MobileConflictError),
    ):
        raise HTTPException(status_code=409, detail=str(error)) from error
    if isinstance(
        error,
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
            DotsRuntimeError,
            DaedalusError,
        ),
    ):
        raise HTTPException(status_code=422, detail=str(error)) from error
    if isinstance(error, ValueError):
        raise HTTPException(status_code=422, detail=str(error)) from error
    raise error


def dots_router(state: Any) -> APIRouter:
    """Mount all `/api/dots/*` personal agent REST and SSE routes."""
    router = APIRouter(prefix="/api/dots", tags=["dots"])

    def _dots() -> DotsRuntime:
        return state.dots

    # ------------------------------------------------------------------ missions
    @router.get("/missions")
    def list_missions(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {"missions": _dots().list_missions(limit=limit)}

    @router.post("/missions", status_code=201)
    def create_mission(body: CreateMissionRequest) -> dict[str, Any]:
        try:
            mission = _dots().create_mission(
                objective=body.objective,
                title=body.title,
                workspace_root=body.workspace_root,
                workspace_kind=body.workspace_kind,
                constraints=body.constraints.to_contract() if body.constraints else None,
                actor=body.actor,
            )
            return {"mission": mission.to_dict()}
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/missions/{mission_id}")
    def get_mission(mission_id: str) -> dict[str, Any]:
        try:
            return _dots().describe_mission(mission_id)
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/missions/{mission_id}/files")
    def list_mission_files(
        mission_id: str,
        max_files: int = Query(default=120, ge=1, le=500),
    ) -> dict[str, Any]:
        try:
            return _dots().list_workspace_files(mission_id, max_files=max_files)
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/missions/{mission_id}/file")
    def read_mission_file(
        mission_id: str,
        path: str = Query(min_length=1, max_length=512),
    ) -> dict[str, Any]:
        try:
            return _dots().read_workspace_file(mission_id, path)
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/missions/{mission_id}/sources")
    def list_mission_sources(
        mission_id: str,
        max_files: int = Query(default=120, ge=1, le=400),
    ) -> dict[str, Any]:
        try:
            return _dots().list_sources(mission_id, max_files=max_files)
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/sources", status_code=201)
    def ingest_mission_sources(
        mission_id: str,
        body: IngestSourcesRequest,
    ) -> dict[str, Any]:
        try:
            return _dots().ingest_sources(
                mission_id,
                [{"name": f.name, "content": f.content} for f in body.files],
                actor=body.actor,
            )
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/missions/{mission_id}/source-snippet")
    def get_mission_source_snippet(
        mission_id: str,
        path: str = Query(min_length=1, max_length=512),
        heading: str = Query(default="", max_length=200),
        expected_hash: str = Query(default="", max_length=64),
    ) -> dict[str, Any]:
        try:
            return _dots().get_source_snippet(
                mission_id,
                path,
                heading=heading,
                expected_hash=expected_hash,
            )
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/missions/{mission_id}/blobs/{digest}")
    def read_mission_blob(
        mission_id: str,
        digest: str,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=128_000, ge=256, le=256_000),
    ) -> dict[str, Any]:
        try:
            return _dots().read_authorized_blob(
                mission_id,
                digest,
                offset=offset,
                limit=limit,
            )
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/chat")
    def chat_mission(mission_id: str, body: ChatRequest) -> JSONResponse:
        try:
            payload = _dots().run_chat(
                mission_id,
                message=body.message,
                user_text=body.user_text,
                wait=body.wait,
                actor=body.actor,
                thinking_effort=body.thinking_effort,
                role_preset=body.role_preset,
                enabled_capabilities=body.enabled_capabilities,
                record_memory=body.record_memory,
                save_preference=body.save_preference,
                preference_rule=body.preference_rule,
            )
            status = 200 if body.wait else 202
            return JSONResponse(status_code=status, content=payload)
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/steer")
    def steer_mission(mission_id: str, body: SteerRequest) -> dict[str, Any]:
        try:
            return _dots().steer_mission(
                mission_id,
                actor=body.actor,
                instruction=body.instruction,
                updated_constraints=(
                    body.updated_constraints.to_contract() if body.updated_constraints else None
                ),
            )
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/pause")
    def pause_mission(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        try:
            mission = _dots().pause_mission(mission_id, actor=body.actor, reason=body.reason)
            return {"mission": mission}
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/cancel")
    def cancel_mission(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        try:
            return {
                "mission": _dots().cancel_mission(mission_id, actor=body.actor, reason=body.reason)
            }
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/recover")
    def recover_mission(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        try:
            return _dots().recover_mission(mission_id, actor=body.actor, reason=body.reason)
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/missions/{mission_id}/clear-taint")
    def clear_mission_taint(mission_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        try:
            mission = _dots().clear_taint(mission_id, actor=body.actor, reason=body.reason)
            return {"mission": mission}
        except Exception as error:
            _raise_http(error)
            raise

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
        mission = dots.missions.get_mission(mission_id)
        if mission is None:
            raise HTTPException(status_code=404, detail=f"unknown mission {mission_id!r}")

        cursor = after_seq
        raw_last_id = request.headers.get("last-event-id", "").strip()
        if raw_last_id.isdigit():
            cursor = max(cursor, int(raw_last_id))

        async def _event_generator() -> AsyncIterator[str]:
            nonlocal cursor
            backlog = dots.events.events_after(mission_id, cursor)
            for evt in backlog:
                cursor = evt.seq
                yield evt.to_sse()
            if once or not follow:
                return

            while True:
                if await request.is_disconnected():
                    return
                current = dots.missions.get_mission(mission_id)
                if (
                    current is not None
                    and not dots.is_mission_busy(mission_id)
                    and current.status in RUN_TERMINAL
                ):
                    tail = dots.events.events_after(mission_id, cursor)
                    for evt in tail:
                        cursor = evt.seq
                        yield evt.to_sse()
                    return
                batch = await asyncio.to_thread(
                    dots.events.wait_for_events,
                    mission_id,
                    after_seq=cursor,
                    timeout_sec=heartbeat_sec,
                )
                if batch:
                    for evt in batch:
                        cursor = evt.seq
                        yield evt.to_sse()
                else:
                    yield ": heartbeat\n\n"

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # -------------------------------------------------------- asynchronous approvals
    @router.get("/approvals")
    def list_approvals(
        mission_id: str = Query(default=""),
        status: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return {
            "approvals": _dots().list_approvals(
                mission_id=mission_id,
                status=status,
                limit=limit,
            ),
            "signature_enforced": _dots().identity.enforced,
        }

    @router.post("/approvals/{outbox_id}/approve")
    def approve_outbox(outbox_id: str, body: ApproveOutboxRequest) -> dict[str, Any]:
        try:
            return _dots().approve_outbox(
                outbox_id,
                approved_by=body.approved_by,
                signature=body.signature,
                expected_args_digest=body.expected_args_digest,
                auto_resume=body.auto_resume,
                wait=body.wait,
            )
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/approvals/{outbox_id}/reject")
    def reject_outbox(outbox_id: str, body: RejectOutboxRequest) -> dict[str, Any]:
        try:
            return _dots().reject_outbox(
                outbox_id,
                rejected_by=body.rejected_by,
                reason=body.reason,
            )
        except Exception as error:
            _raise_http(error)
            raise

    # ------------------------------------------------------------ thermodynamic memories
    @router.get("/memories")
    def list_memories(
        scope: str = Query(default=""),
        layer: str = Query(default=""),
        include_tainted: bool = Query(default=False),
        include_superseded: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        try:
            scopes = (scope,) if scope else ()
            return _dots().memory_snapshot(
                scopes=scopes,
                layer=layer,
                include_tainted=include_tainted,
                include_superseded=include_superseded,
                limit=limit,
            )
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/memories/nebula")
    def get_memory_nebula(
        include_superseded: bool = Query(default=True),
        include_tainted: bool = Query(default=True),
    ) -> dict[str, Any]:
        return _dots().memory_nebula(
            include_superseded=include_superseded,
            include_tainted=include_tainted,
        )

    @router.post("/memories/nebula/seed-demo")
    def post_seed_demo_nebula(
        reset: bool = Query(default=False),
        actor: str = Query(default="owner"),
    ) -> dict[str, Any]:
        res = _dots().seed_demo_nebula(reset=reset, actor=actor)
        return {**res, "nebula": _dots().memory_nebula()}

    @router.delete("/memories/nebula/seed-demo")
    def delete_seed_demo_nebula(actor: str = Query(default="owner")) -> dict[str, Any]:
        res = _dots().clear_demo_nebula(actor=actor)
        return {**res, "nebula": _dots().memory_nebula()}

    @router.get("/memories/recall")
    def recall_memories(
        q: str = Query(min_length=1, max_length=500),
        scope: str = Query(default="global"),
        limit: int = Query(default=8, ge=1, le=30),
        include_tainted: bool = Query(default=False),
    ) -> dict[str, Any]:
        hits = _dots().memory.recall(
            q,
            scopes=(scope,),
            limit=limit,
            include_tainted=include_tainted,
            reinforce_hits=False,
        )
        return {"query": q, "hits": [h.to_dict() for h in hits]}

    @router.post("/memories", status_code=201)
    def save_memory(body: SaveMemoryRequest) -> dict[str, Any]:
        try:
            outcome = _dots().memory.remember(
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
            return {
                "memory": outcome.record.to_dict(),
                "created": outcome.created,
                "deduplicated": outcome.deduplicated,
                "requires_confirmation": outcome.requires_confirmation,
            }
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/memories/{memory_id}/confirm")
    def confirm_memory(memory_id: str, body: ConfirmMemoryRequest) -> dict[str, Any]:
        try:
            rec = _dots().confirm_memory(
                memory_id,
                confirmed_by=body.confirmed_by,
                pin=body.pin,
                promote_layer=body.promote_layer,
                importance=body.importance,
            )
            return {"memory": rec.to_dict()}
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/memories/{memory_id}/reinforce")
    def reinforce_memory(memory_id: str, body: LifecycleActionRequest) -> dict[str, Any]:
        try:
            rec = _dots().memory.reinforce_memory(memory_id, actor=body.actor)
            return {"memory": rec.to_dict()}
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/memories/{memory_id}/evolve")
    def evolve_memory(memory_id: str, body: EvolveMemoryRequest) -> dict[str, Any]:
        try:
            old_rec, new_rec = _dots().memory.evolve_memory(
                memory_id,
                new_content=body.new_content,
                actor=body.actor,
                confirmed_by=body.confirmed_by,
                source_ref=body.source_ref,
            )
            return {"superseded": old_rec.to_dict(), "evolved": new_rec.to_dict()}
        except Exception as error:
            _raise_http(error)
            raise

    @router.delete("/memories/{memory_id}")
    def delete_memory(memory_id: str, actor: str = Query(default="owner")) -> dict[str, Any]:
        deleted = _dots().memory.forget(memory_id, actor=actor)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"unknown memory {memory_id!r}")
        return {"deleted": True, "memory_id": memory_id}

    @router.post("/memories/prune")
    def prune_cold_memories(body: PruneMemoriesRequest) -> dict[str, Any]:
        report = _dots().memory.forget_cold_memories(
            scopes=tuple(body.scopes),
            threshold=body.threshold,
            dry_run=body.dry_run,
            actor=body.actor,
        )
        return {
            "evaluated": report.evaluated,
            "forgotten_ids": list(report.forgotten_ids),
            "forgotten_count": len(report.forgotten_ids),
            "protected_count": report.protected_count,
            "threshold": report.threshold,
            "dry_run": report.dry_run,
        }

    # ------------------------------------------------------------------ channels
    @router.get("/channels")
    def list_channels() -> dict[str, Any]:
        return {
            "channels": _dots().channels.channels(),
            "recent_receipts": _dots().channels.recent_receipts(limit=25),
        }

    # -------------------------------------------------------- triggers & kill switch
    @router.get("/triggers")
    def list_triggers(mission_id: str = Query(default="")) -> dict[str, Any]:
        dots = _dots()
        items = dots.triggers.describe_all_triggers(mission_id=mission_id)
        templates = [
            {
                **{k: (v.value if hasattr(v, "value") else list(v) if isinstance(v, tuple) else v) for k, v in tpl.items()},
                "timezone": dots.triggers.timezone_name,
            }
            for tpl in TASK_PLAN_TEMPLATES.values()
        ]
        return {
            "triggers": items,
            "templates": templates,
            "recent_runs": [r.to_dict() for r in dots.triggers.list_runs(limit=20)],
            "timezone": dots.triggers.timezone_name,
            "kill_switch": dots.triggers.kill_switch_status(),
            "daemon_running": dots.triggers.is_running,
        }

    @router.get("/triggers/runs")
    def list_trigger_runs(
        trigger_id: str = Query(default=""),
        limit: int = Query(default=30, ge=1, le=200),
    ) -> dict[str, Any]:
        dots = _dots()
        return {
            "runs": [
                r.to_dict() for r in dots.triggers.list_runs(trigger_id=trigger_id, limit=limit)
            ]
        }

    @router.post("/triggers", status_code=201)
    def create_trigger(body: CreateTriggerRequest) -> dict[str, Any]:
        try:
            described = _dots().create_trigger(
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
            return {"trigger": described, "daemon_running": _dots().triggers.is_running}
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/triggers/tick")
    def tick_triggers() -> dict[str, Any]:
        decisions = _dots().triggers.tick()
        return {"decisions": [d.to_dict() for d in decisions]}

    @router.post("/triggers/{trigger_id}/toggle")
    def toggle_trigger(trigger_id: str, body: ToggleTriggerRequest) -> dict[str, Any]:
        try:
            described = _dots().toggle_trigger(trigger_id, body.enabled)
            return {"trigger": described, "daemon_running": _dots().triggers.is_running}
        except Exception as error:
            _raise_http(error)
            raise

    @router.post("/triggers/{trigger_id}/webhook")
    def fire_webhook_trigger(trigger_id: str, body: WebhookFireRequest) -> dict[str, Any]:
        try:
            decision = _dots().triggers.fire_webhook(
                trigger_id,
                payload=body.payload,
                dedup_key=body.dedup_key,
            )
            return {"decision": decision.to_dict()}
        except Exception as error:
            _raise_http(error)
            raise

    @router.get("/kill-switch")
    def get_kill_switch() -> dict[str, Any]:
        return {"kill_switch": _dots().triggers.kill_switch_status()}

    @router.post("/kill-switch")
    def set_kill_switch(body: KillSwitchRequest) -> dict[str, Any]:
        try:
            status = _dots().set_kill_switch(
                active=body.active,
                actor=body.actor,
                reason=body.reason,
            )
            return {"kill_switch": status}
        except Exception as error:
            _raise_http(error)
            raise

    # ---------------------------------------------- periodic verifier, digest & connectors
    @router.post("/missions/{mission_id}/verify")
    def verify_mission(mission_id: str, body: VerifyMissionRequest) -> dict[str, Any]:
        report = _dots().verifier.verify_mission(
            mission_id,
            expected_files=tuple(body.expected_files),
            auto_pause_on_drift=body.auto_pause_on_drift,
            actor=body.actor,
        )
        return {"verification": report.to_dict()}

    @router.get("/digest")
    def daily_digest(
        day: str = Query(default=""),
        push: bool = Query(default=False),
    ) -> dict[str, Any]:
        verifier = _dots().verifier
        digest = (
            verifier.push_daily_digest(day_iso=day)
            if push
            else verifier.generate_daily_digest(day_iso=day, record_event=False)
        )
        return {"digest": digest.to_dict()}

    @router.get("/work-brief")
    def daily_work_brief(
        day: str = Query(default=""),
        push: bool = Query(default=False),
    ) -> dict[str, Any]:
        dots = _dots()
        brief = dots.push_work_brief(day_iso=day) if push else dots.build_work_brief(day_iso=day)
        return {"brief": brief}

    @router.get("/connectors")
    def list_connectors() -> dict[str, Any]:
        return {"connectors": _dots().connectors.list_connectors()}

    # ---------------------------------------------- activity radar & yesterday report
    @router.get("/radar")
    def get_radar(
        scan: bool = Query(default=False),
        fetch_remote: bool = Query(default=False),
        day: str = Query(default=""),
        source_kind: str = Query(default=""),
        status: str = Query(default=""),
        include_dismissed: bool = Query(default=False),
    ) -> dict[str, Any]:
        try:
            return _dots().get_radar_snapshot(
                scan=scan,
                include_remote=fetch_remote,
                day_iso=day,
                source_kind=source_kind,
                status=status,
                include_dismissed=include_dismissed,
            )
        except Exception as error:
            _raise_http(error)

    @router.get("/radar/sources")
    def list_radar_sources() -> dict[str, Any]:
        return {"sources": _dots().radar.list_sources()}

    @router.post("/radar/sources", status_code=201)
    def add_radar_source(body: RadarSourceCreateRequest) -> dict[str, Any]:
        try:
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
        except Exception as error:
            _raise_http(error)

    @router.post("/radar/sources/{source_id}/toggle")
    def toggle_radar_source(source_id: str, body: RadarSourceToggleRequest) -> dict[str, Any]:
        try:
            source = _dots().radar.update_source(
                source_id,
                enabled=body.enabled,
                fetch_remote=body.fetch_remote,
                label=body.label,
            )
            return {"source": source}
        except Exception as error:
            _raise_http(error)

    @router.delete("/radar/sources/{source_id}")
    def delete_radar_source(source_id: str) -> dict[str, Any]:
        removed = _dots().radar.delete_source(source_id)
        if not removed:
            raise HTTPException(status_code=404, detail=f"未找到监控源：{source_id!r}")
        return {"deleted": True, "source_id": source_id}

    @router.post("/radar/discover")
    def discover_radar_sources(body: RadarDiscoverRequest) -> dict[str, Any]:
        try:
            candidates = _dots().radar.discover_local_candidates(auto_add=body.auto_add)
            if body.auto_add:
                _dots().radar.scan(include_remote=False)
            return {"candidates": candidates, "sources": _dots().radar.list_sources()}
        except Exception as error:
            _raise_http(error)

    @router.post("/radar/scan")
    def scan_radar_sources(body: RadarScanRequest) -> dict[str, Any]:
        try:
            scan_result = _dots().radar.scan(
                include_remote=body.fetch_remote,
                lookback_days=body.lookback_days,
            )
            snapshot = _dots().get_radar_snapshot(scan=False)
            return {"scan_result": scan_result, **snapshot}
        except Exception as error:
            _raise_http(error)

    @router.post("/radar/ingest", status_code=201)
    def ingest_radar_item(body: RadarIngestRequest) -> dict[str, Any]:
        try:
            item = _dots().radar.ingest_item(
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
            return {"item": item}
        except Exception as error:
            _raise_http(error)

    @router.post("/radar/items/{item_id}/dismiss")
    def dismiss_radar_item(item_id: str, body: RadarDismissRequest) -> dict[str, Any]:
        try:
            item = _dots().radar.dismiss_item(item_id, dismissed=body.dismissed)
            return {"item": item}
        except Exception as error:
            _raise_http(error)

    @router.post("/radar/items/{item_id}/promote")
    def promote_radar_item(item_id: str) -> dict[str, Any]:
        try:
            return _dots().promote_radar_item_to_mission(item_id)
        except Exception as error:
            _raise_http(error)

    @router.get("/radar/daily-report")
    def get_daily_radar_report(
        day: str = Query(default="yesterday"),
        scan: bool = Query(default=False),
        fetch_remote: bool = Query(default=False),
        push: bool = Query(default=False),
    ) -> dict[str, Any]:
        try:
            report = _dots().build_daily_report(
                day_iso=day,
                scan=scan,
                include_remote=fetch_remote,
                push=push,
            )
            return {"report": report}
        except Exception as error:
            _raise_http(error)

    # ---------------------------------------------- Android Companion & Cross-App Bridge
    @router.get("/mobile/status")
    def get_mobile_status() -> dict[str, Any]:
        return _dots().get_mobile_status()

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
        )
        base_url = str(request.base_url).rstrip("/")
        pair_uri = (
            f"daewings://pair?server={quote(base_url, safe='')}"
            f"&token={quote(issued['token'], safe='')}"
            f"&name={quote(issued['device']['name'], safe='')}"
            f"&device_id={quote(issued['device']['device_id'], safe='')}"
        )
        return {**issued, "server_url": base_url, "pair_uri": pair_uri}

    @router.delete("/mobile/devices/{device_id}")
    def revoke_mobile_device(device_id: str, request: Request) -> dict[str, Any]:
        guard = getattr(request.app.state, "access", None)
        if guard is None or not guard.revoke_device(device_id):
            raise HTTPException(status_code=404, detail=f"未找到设备：{device_id!r}")
        return {"revoked": True, "device_id": device_id}

    @router.post("/mobile/share", status_code=201)
    def ingest_mobile_share(body: MobileShareRequest) -> dict[str, Any]:
        try:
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
        except Exception as error:
            _raise_http(error)

    @router.get("/shares")
    def list_shares(
        limit: int = Query(default=50, ge=1, le=200),
        status: str = Query(default=""),
        query: str = Query(default=""),
    ) -> dict[str, Any]:
        try:
            items = _dots().shares.list_shares(
                limit=limit,
                processing_status=status,
                query=query,
            )
            return {"shares": [it.to_dict() for it in items]}
        except Exception as error:
            _raise_http(error)

    # ---------------------------------------------- Proactive Next-Step Actions & Commitments
    @router.get("/proactive/opportunities")
    def get_proactive_opportunities(
        mission_id: str = Query(default=""),
        message: str = Query(default=""),
        answer: str = Query(default=""),
        limit: int = Query(default=2, ge=0, le=2),
    ) -> dict[str, Any]:
        try:
            rt = _dots()
            items = rt.proactive.evaluate_opportunities(
                rt,
                mission_id=mission_id,
                message=message,
                answer=answer,
                limit=limit,
            )
            return {"opportunities": items}
        except Exception as error:
            _raise_http(error)

    @router.post("/proactive/actions/accept")
    def accept_proactive_action(body: ProactiveActionAcceptRequest) -> dict[str, Any]:
        try:
            return _dots().accept_proactive_action(
                action_type=body.action_type,
                action_key=body.action_key,
                payload=body.payload,
                actor=body.actor,
            )
        except Exception as error:
            _raise_http(error)

    @router.post("/proactive/actions/dismiss")
    def dismiss_proactive_action(body: ProactiveActionDismissRequest) -> dict[str, Any]:
        try:
            return _dots().proactive.dismiss_action(
                action_key=body.action_key,
                action_type=body.action_type,
            )
        except Exception as error:
            _raise_http(error)

    @router.get("/commitments")
    def list_commitments(
        status: str = Query(default=""),
        mission_id: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        try:
            rt = _dots()
            items = rt.proactive.list_commitments(
                status=status,
                mission_id=mission_id,
                limit=limit,
            )
            return {
                "commitments": [c.to_dict() for c in items],
                "action_feedback": rt.proactive.list_action_feedback(limit=200),
                "enabled_channels": rt.channels.enabled_channel_names(),
            }
        except Exception as error:
            _raise_http(error)

    @router.post("/commitments", status_code=201)
    def create_commitment(body: CommitmentCreateRequest) -> dict[str, Any]:
        try:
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
        except Exception as error:
            _raise_http(error)

    @router.patch("/commitments/{commitment_id}")
    def update_commitment(commitment_id: str, body: CommitmentUpdateRequest) -> dict[str, Any]:
        try:
            return {
                "commitment": _dots().update_commitment(
                    commitment_id,
                    status=body.status,
                    checklist=body.checklist,
                    due_at=body.due_at,
                    reminder_at=body.reminder_at,
                )
            }
        except Exception as error:
            _raise_http(error)

    @router.get("/commitments/{commitment_id}/ics")
    def export_commitment_ics(commitment_id: str) -> Response:
        try:
            ics_text = _dots().proactive.render_ics(commitment_id)
            return Response(
                content=ics_text,
                media_type="text/calendar; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{commitment_id}.ics"'},
            )
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/notifications", status_code=201)
    def ingest_mobile_notification(body: MobileNotificationRequest) -> dict[str, Any]:
        try:
            rt = _dots()
            return rt.mobile.ingest_notification(
                device_id=body.device_id,
                app_package=body.app_package,
                app_label=body.app_label,
                title=body.title,
                body=body.body,
                posted_at=body.posted_at,
                radar=rt.radar,
            )
        except Exception as error:
            _raise_http(error)

    @router.get("/mobile/actions")
    def list_mobile_actions(
        status: str = Query(default=""),
        limit: int = Query(default=40, ge=1, le=200),
    ) -> dict[str, Any]:
        try:
            return {"actions": _dots().mobile.list_actions(status=status, limit=limit)}
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/actions", status_code=201)
    def queue_mobile_action(body: MobileActionCreateRequest) -> dict[str, Any]:
        try:
            action = _dots().mobile.queue_action(
                target_app=body.target_app,
                action_kind=body.action_kind,
                payload=body.payload,
                reason=body.reason,
                device_id=body.device_id,
            )
            return {"action": action}
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/actions/{action_id}/approve")
    def approve_mobile_action(action_id: str, body: MobileActionApproveRequest) -> dict[str, Any]:
        try:
            return {"action": _dots().mobile.approve_action(action_id, approved_by=body.approved_by)}
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/actions/{action_id}/reject")
    def reject_mobile_action(action_id: str, body: MobileActionRejectRequest) -> dict[str, Any]:
        try:
            return {
                "action": _dots().mobile.reject_action(
                    action_id,
                    rejected_by=body.rejected_by,
                    reason=body.reason,
                )
            }
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/actions/claim")
    def claim_mobile_actions(body: MobileActionClaimRequest) -> dict[str, Any]:
        try:
            actions = _dots().mobile.claim_next_actions(
                device_id=body.device_id,
                limit=body.limit,
                lease_sec=body.lease_sec,
            )
            return {"actions": actions}
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/actions/{action_id}/result")
    def report_mobile_action_result(
        action_id: str, body: MobileActionResultRequest
    ) -> dict[str, Any]:
        try:
            rt = _dots()
            action = rt.mobile.report_action_result(
                action_id,
                ok=body.ok,
                result_summary=body.result_summary,
                error=body.error,
                claim_token=body.claim_token,
                device_id=body.device_id,
                attempt_id=body.attempt_id,
                radar=rt.radar,
            )
            return {"action": action}
        except Exception as error:
            _raise_http(error)

    @router.post("/mobile/actions/{action_id}/reconcile")
    def reconcile_mobile_action(
        action_id: str, body: MobileActionReconcileRequest
    ) -> dict[str, Any]:
        try:
            action = _dots().mobile.resolve_reconcile_action(
                action_id,
                outcome=body.outcome,
                actor=body.actor,
                note=body.note,
                expected_claim_token=body.expected_claim_token,
            )
            return {"action": action}
        except Exception as error:
            _raise_http(error)

    return router
