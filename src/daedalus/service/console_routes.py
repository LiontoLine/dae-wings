"""Server-rendered HTML routes for the standalone Dae-Wings personal agent workbench."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from daedalus import __version__
from daedalus.application.observability import log_context


def console_router(state: Any, templates: Any) -> APIRouter:
    """Mount standalone Dae-Wings frontend entry routes (`/`, `/wings`, `/dots`)."""
    router = APIRouter()

    def _render_wings(request: Request, *, mission: str = "", outbox: str = "") -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "dots.html",
            {
                "version": __version__,
                "workspace": str(state.settings.workspace.root_path),
                "initial_mission_id": mission,
                "initial_outbox_id": outbox,
            },
        )

    @router.get("/", response_class=HTMLResponse)
    @router.get("/wings", response_class=HTMLResponse)
    @router.get("/dots", response_class=HTMLResponse)
    def console_wings(request: Request, mission: str = "", outbox: str = "") -> HTMLResponse:
        """Dae-Wings personal agent workbench: standalone full-viewport UI."""
        with log_context(component="wings"):
            return _render_wings(request, mission=mission, outbox=outbox)

    @router.get("/wings/nebula", response_class=HTMLResponse)
    @router.get("/nebula", response_class=HTMLResponse)
    def console_nebula(request: Request) -> HTMLResponse:
        """Dae-Wings Memory Nebula observatory: interactive starfield graph."""
        with log_context(component="wings_nebula"):
            return templates.TemplateResponse(
                request,
                "nebula.html",
                {
                    "version": __version__,
                    "workspace": str(state.settings.workspace.root_path),
                },
            )

    return router
