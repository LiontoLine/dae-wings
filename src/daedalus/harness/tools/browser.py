"""Isolated Playwright browser tools with mandatory tainting and per-connector credential scope.

Two explicitly tiered tools:
- `browser_browse` (L0 READ_ONLY, `requires_network=True`, `produces_tainted_output=True`):
  Read-only page inspection in an ephemeral browser context. Always passes `check_egress()`,
  always returns `tainted=True`, and scrubs 100% of scoped connector secrets from output.
- `browser_interact` (L3 PRIVILEGED_IRREVERSIBLE, `requires_network=True`,
  `produces_tainted_output=True`):
  Clicks, typing, login, and form submission. Always frozen in `AWAITING_APPROVAL` by
  `ActionPolicyEngine` + `ToolOutbox` until explicitly approved; binds connector credentials
  strictly to `browser_interact` and allowlisted domains.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from daedalus.errors import BoundaryViolation, DaedalusError
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.redact import redact_text
from daedalus.security.connectors import ConnectorVault
from daedalus.security.egress import check_egress


class BrowserUnavailableError(DaedalusError):
    code = "browser_unavailable"


@dataclass(frozen=True, slots=True)
class BrowserSnapshot:
    url: str
    title: str
    text: str
    status_code: int = 200
    final_url: str = ""


class BrowserBackend(Protocol):
    def browse(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout_sec: float,
        max_chars: int,
    ) -> BrowserSnapshot: ...

    def interact(
        self,
        url: str,
        *,
        actions: list[dict[str, Any]],
        headers: dict[str, str],
        timeout_sec: float,
        max_chars: int,
    ) -> BrowserSnapshot: ...


class PlaywrightBrowserBackend:
    """Ephemeral headless Chromium backend via optional Playwright; zero persistent profile."""

    def __init__(self, *, headless: bool = True) -> None:
        self.headless = bool(headless)

    @staticmethod
    def _load_playwright() -> Any:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as error:
            raise BrowserUnavailableError(
                "Playwright is not installed; install optional browser dependency "
                "or run inside a browser-enabled sandbox container"
            ) from error
        return sync_playwright

    def browse(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout_sec: float,
        max_chars: int,
    ) -> BrowserSnapshot:
        sync_playwright = self._load_playwright()
        timeout_ms = int(max(1.0, timeout_sec) * 1000)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=self.headless)
            try:
                ctx = browser.new_context(extra_http_headers=headers or None)
                try:
                    page = ctx.new_page()
                    resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    status = int(resp.status) if resp is not None else 200
                    title = str(page.title() or "")
                    text = str(page.inner_text("body") or "")[:max_chars]
                    return BrowserSnapshot(
                        url=url,
                        title=title,
                        text=text,
                        status_code=status,
                        final_url=str(page.url or url),
                    )
                finally:
                    ctx.close()
            finally:
                browser.close()

    def interact(
        self,
        url: str,
        *,
        actions: list[dict[str, Any]],
        headers: dict[str, str],
        timeout_sec: float,
        max_chars: int,
    ) -> BrowserSnapshot:
        sync_playwright = self._load_playwright()
        timeout_ms = int(max(1.0, timeout_sec) * 1000)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=self.headless)
            try:
                ctx = browser.new_context(extra_http_headers=headers or None)
                try:
                    page = ctx.new_page()
                    resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    for step in actions:
                        kind = str(step.get("type") or "").strip().lower()
                        selector = str(step.get("selector") or "")
                        if kind == "fill" and selector:
                            page.fill(selector, str(step.get("value") or ""), timeout=timeout_ms)
                        elif kind == "click" and selector:
                            page.click(selector, timeout=timeout_ms)
                        elif kind == "press" and selector:
                            page.press(
                                selector,
                                str(step.get("key") or "Enter"),
                                timeout=timeout_ms,
                            )
                    status = int(resp.status) if resp is not None else 200
                    title = str(page.title() or "")
                    text = str(page.inner_text("body") or "")[:max_chars]
                    return BrowserSnapshot(
                        url=url,
                        title=title,
                        text=text,
                        status_code=status,
                        final_url=str(page.url or url),
                    )
                finally:
                    ctx.close()
            finally:
                browser.close()


def register_browser_tools(
    registry: ToolRegistry,
    *,
    backend: BrowserBackend | None = None,
    connectors: ConnectorVault | None = None,
    allowed_domains: Sequence[str] = (),
    allow_loopback: bool = False,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
    timeout_sec: float = 20.0,
    max_text_chars: int = 12_000,
) -> None:
    """Register `browser_browse` (L0 tainted) and `browser_interact` (L3 tainted)."""
    engine = backend or PlaywrightBrowserBackend()
    domains = tuple(allowed_domains)

    def _scrub(text: str) -> str:
        if connectors is not None:
            return connectors.scrub_text(text)
        return redact_text(text)

    def _resolve_headers(
        connector_id: str,
        *,
        tool_name: str,
        url: str,
        method: str,
    ) -> dict[str, str]:
        if not connector_id:
            return {}
        if connectors is None:
            raise BoundaryViolation(
                f"connector {connector_id!r} requested but no ConnectorVault is configured"
            )
        return connectors.build_auth_headers(
            connector_id,
            tool_name=tool_name,
            target_url=url,
            method=method,
            allow_loopback=allow_loopback,
        )

    def _check_target(url: str, method: str) -> None:
        decision = check_egress(
            url,
            method=method,
            allowed_domains=domains,
            allowed_methods=(method,),
            allow_loopback=allow_loopback,
            resolver=dns_resolver,
        )
        if not decision.allowed:
            raise BoundaryViolation(f"browser target blocked by egress policy: {decision.reason}")

    def _handle_browse(args: dict[str, Any]) -> ToolResult:
        url = str(args["url"]).strip()
        connector_id = str(args.get("connector_id") or "").strip()
        limit = min(max(256, int(args.get("max_chars", max_text_chars))), max_text_chars)
        _check_target(url, "GET")
        headers = _resolve_headers(connector_id, tool_name="browser_browse", url=url, method="GET")
        snap = engine.browse(url, headers=headers, timeout_sec=timeout_sec, max_chars=limit)
        if snap.final_url and snap.final_url != url:
            _check_target(snap.final_url, "GET")
        payload = {
            "url": _scrub(snap.final_url or snap.url),
            "status_code": snap.status_code,
            "title": _scrub(snap.title)[:300],
            "text": _scrub(snap.text)[:limit],
        }
        return ToolResult(
            call_id="",
            tool_name="browser_browse",
            ok=200 <= snap.status_code < 400,
            output=json.dumps(payload, ensure_ascii=False),
            tainted=True,
        )

    def _handle_interact(args: dict[str, Any]) -> ToolResult:
        url = str(args["url"]).strip()
        actions = list(args.get("actions") or [])
        connector_id = str(args.get("connector_id") or "").strip()
        limit = min(max(256, int(args.get("max_chars", max_text_chars))), max_text_chars)
        _check_target(url, "POST")
        headers = _resolve_headers(
            connector_id,
            tool_name="browser_interact",
            url=url,
            method="POST",
        )
        snap = engine.interact(
            url,
            actions=actions,
            headers=headers,
            timeout_sec=timeout_sec,
            max_chars=limit,
        )
        payload = {
            "url": _scrub(snap.final_url or snap.url),
            "status_code": snap.status_code,
            "title": _scrub(snap.title)[:300],
            "text": _scrub(snap.text)[:limit],
            "actions_count": len(actions),
        }
        return ToolResult(
            call_id="",
            tool_name="browser_interact",
            ok=200 <= snap.status_code < 400,
            output=json.dumps(payload, ensure_ascii=False),
            tainted=True,
        )

    registry.register(
        ToolSpec(
            name="browser_browse",
            description=(
                "Read-only isolated browser inspection of an allowlisted URL "
                "(output is always marked tainted)."
            ),
            risk_level=ActionRiskLevel.READ_ONLY,
            requires_network=True,
            produces_tainted_output=True,
            input_schema={
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": {"type": "string", "minLength": 1},
                    "connector_id": {"type": "string"},
                    "max_chars": {"type": "integer", "minimum": 256, "maximum": 12_000},
                },
                "additionalProperties": False,
            },
        ),
        _handle_browse,
    )
    registry.register(
        ToolSpec(
            name="browser_interact",
            description=(
                "Authenticated or mutating browser form interaction (L3 privileged: "
                "requires explicit approval and always returns tainted output)."
            ),
            risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
            requires_network=True,
            produces_tainted_output=True,
            input_schema={
                "type": "object",
                "required": ["url", "actions"],
                "properties": {
                    "url": {"type": "string", "minLength": 1},
                    "connector_id": {"type": "string"},
                    "actions": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "object"},
                    },
                    "max_chars": {"type": "integer", "minimum": 256, "maximum": 12_000},
                },
                "additionalProperties": False,
            },
        ),
        _handle_interact,
    )
