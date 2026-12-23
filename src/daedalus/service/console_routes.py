"""Server-rendered HTML routes for the standalone Dae-Wings personal agent workbench."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from daedalus import __version__
from daedalus.application.observability import log_context
from daedalus.service.access import loopback

_STRICT_CSP_BASE = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
)
STRICT_CSP_STANDARD = _STRICT_CSP_BASE + "frame-ancestors 'none'"
STRICT_CSP_PREVIEW = _STRICT_CSP_BASE + "frame-ancestors 'self'"


def _allow_local_preview_framing(request: Request, enabled: bool) -> bool:
    if not enabled or request.client is None:
        return False
    return bool(loopback(request.client.host))


def _apply_strict_security_headers(response: HTMLResponse, *, allow_self_frame: bool = False) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    if allow_self_frame:
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Content-Security-Policy"] = STRICT_CSP_PREVIEW
    else:
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = STRICT_CSP_STANDARD


def console_router(state: Any, templates: Any) -> APIRouter:
    """Mount standalone Dae-Wings frontend entry routes (`/`, `/wings`, `/dots`)."""
    router = APIRouter()

    def _render_wings(
        request: Request,
        *,
        mission: str = "",
        outbox: str = "",
        android_preview: bool = False,
    ) -> HTMLResponse:
        is_preview = _allow_local_preview_framing(request, android_preview)
        response = templates.TemplateResponse(
            request,
            "dots.html",
            {
                "version": __version__,
                "workspace": str(state.settings.workspace.root_path),
                "initial_mission_id": mission,
                "initial_outbox_id": outbox,
                "android_preview": is_preview,
            },
        )
        _apply_strict_security_headers(response, allow_self_frame=is_preview)
        return response

    @router.get("/", response_class=HTMLResponse)
    @router.get("/wings", response_class=HTMLResponse)
    @router.get("/dots", response_class=HTMLResponse)
    def console_wings(
        request: Request,
        mission: str = "",
        outbox: str = "",
        android_preview: int = 0,
    ) -> HTMLResponse:
        """Dae-Wings personal agent workbench: standalone full-viewport UI."""
        with log_context(component="wings"):
            return _render_wings(
                request,
                mission=mission,
                outbox=outbox,
                android_preview=bool(android_preview),
            )

    @router.get("/wings/nebula", response_class=HTMLResponse)
    @router.get("/nebula", response_class=HTMLResponse)
    def console_nebula(request: Request, android_preview: int = 0) -> HTMLResponse:
        """Dae-Wings Memory Nebula observatory: interactive starfield graph."""
        is_preview = _allow_local_preview_framing(request, bool(android_preview))
        with log_context(component="wings_nebula"):
            response = templates.TemplateResponse(
                request,
                "nebula.html",
                {
                    "version": __version__,
                    "workspace": str(state.settings.workspace.root_path),
                },
            )
            _apply_strict_security_headers(response, allow_self_frame=is_preview)
            return response

    @router.get("/wings/mobile-preview", response_class=HTMLResponse)
    def console_mobile_preview(request: Request) -> HTMLResponse:
        """Local loopback-only multi-screen Android layout & native bridge preview studio."""
        if not (request.client and loopback(request.client.host)):
            raise HTTPException(status_code=403, detail="手机多尺寸调试台仅限本机访问")
        with log_context(component="wings_mobile_preview"):
            response = templates.TemplateResponse(
                request,
                "mobile_preview.html",
                {"version": __version__},
            )
            _apply_strict_security_headers(response, allow_self_frame=True)
            return response

    @router.get("/wings/mascot-preview", response_class=HTMLResponse)
    def console_mascot_preview(request: Request) -> HTMLResponse:
        """Local loopback-only interactive 3D mascot concept gallery (Options A-D)."""
        if not (request.client and loopback(request.client.host)):
            raise HTTPException(status_code=403, detail="形象设计预览页仅限本机访问")
        with log_context(component="wings_mascot_preview"):
            response = templates.TemplateResponse(
                request,
                "mascot_preview.html",
                {"version": __version__},
            )
            _apply_strict_security_headers(response, allow_self_frame=True)
            return response

    return router
