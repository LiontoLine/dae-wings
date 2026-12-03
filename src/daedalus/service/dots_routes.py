"""Thin FastAPI JSON + SSE router for the Dots Personal Agent / Harness workbench.

Business logic stays strictly inside `daedalus.harness.runtime.DotsRuntime`; this
module performs request schema validation, error-to-HTTP-status mapping, and SSE
wire formatting over `MissionEventBus`.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from daedalus.application.identity import IdentityRequired
from daedalus.domain.fsm import RUN_TERMINAL
from daedalus.domain.identity import IdentityError
from daedalus.errors import DaedalusError, IllegalTransition
from daedalus.harness.contracts import MemoryLayer, MissionConstraints, WorkspaceKind
from daedalus.harness.handoff import DailyBudgetExhausted, HandoffDriftError, HandoffError
from daedalus.harness.memory import MemoryError as HarnessMemoryError
from daedalus.harness.memory import MemoryPoisoningBlocked
from daedalus.harness.outbox import OutboxError
from daedalus.harness.runtime import (
    DotsApprovalNotFound,
    DotsMissionNotFound,
    DotsRuntime,
    DotsRuntimeError,
)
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
    wait: bool = False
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


def _raise_http(error: Exception) -> None:
    if isinstance(error, (DotsMissionNotFound, DotsApprovalNotFound)):
        raise HTTPException(status_code=404, detail=str(error)) from error
    if isinstance(error, (IdentityError, IdentityRequired, MemoryPoisoningBlocked)):
        raise HTTPException(status_code=403, detail=str(error)) from error
    if isinstance(error, (OutboxError, HandoffDriftError, DailyBudgetExhausted, IllegalTransition)):
        raise HTTPException(status_code=409, detail=str(error)) from error
    if isinstance(
        error,
        (SecretInPayload, HarnessMemoryError, HandoffError, DotsRuntimeError, DaedalusError),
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

    @router.post("/missions/{mission_id}/chat")
    def chat_mission(mission_id: str, body: ChatRequest) -> JSONResponse:
        try:
            payload = _dots().run_chat(
                mission_id,
                message=body.message,
                wait=body.wait,
                actor=body.actor,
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
            rec = _dots().memory.confirm_memory(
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

    return router
