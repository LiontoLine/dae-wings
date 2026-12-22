"""Built-in web fetch tool with per-hop redirect SSRF protection and mandatory tainting."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.security.egress import check_egress


class _GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-verify egress policy on every HTTP 3xx redirect hop to block SSRF bounces."""

    def __init__(
        self,
        *,
        allowed_domains: Sequence[str],
        allowed_methods: Sequence[str],
        allow_loopback: bool,
        resolve_dns: bool,
        dns_resolver: Callable[[str], list[str]] | None,
        max_redirects: int = 3,
    ) -> None:
        self.allowed_domains = tuple(allowed_domains)
        self.allowed_methods = tuple(allowed_methods)
        self.allow_loopback = allow_loopback
        self.resolve_dns = resolve_dns
        self.dns_resolver = dns_resolver
        self.max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._hops += 1
        if self._hops > self.max_redirects:
            raise BoundaryViolation(f"too many HTTP redirects (> {self.max_redirects})")
        resolved_url = urllib.parse.urljoin(req.full_url, str(newurl))
        method = "GET" if code in (301, 302, 303) else req.get_method()
        decision = check_egress(
            resolved_url,
            method=method,
            allowed_domains=self.allowed_domains,
            allowed_methods=self.allowed_methods,
            allow_loopback=self.allow_loopback,
            resolve_dns=self.resolve_dns,
            resolver=self.dns_resolver,
        )
        if not decision.allowed:
            raise BoundaryViolation(f"redirect target blocked by egress policy: {decision.reason}")
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


def register_web_fetch_tool(
    registry: ToolRegistry,
    *,
    allowed_domains: Sequence[str] = (),
    allowed_methods: Sequence[str] = ("GET",),
    allow_loopback: bool = False,
    resolve_dns: bool = True,
    dns_resolver: Callable[[str], list[str]] | None = None,
    timeout_sec: float = 15.0,
    max_response_bytes: int = 256_000,
) -> None:
    """Register `web_fetch` (`L0 READ_ONLY`, `requires_network`, `produces_tainted_output`)."""
    domains = tuple(allowed_domains)
    methods = tuple(allowed_methods)

    def _handle_web_fetch(args: dict[str, Any]) -> ToolResult:
        url = str(args["url"]).strip()
        method = str(args.get("method", "GET")).strip().upper()
        limit = min(int(args.get("max_bytes", max_response_bytes)), max_response_bytes)

        # Defense-in-depth: re-verify egress inside the tool handler alongside ActionPolicyEngine.
        decision = check_egress(
            url,
            method=method,
            allowed_domains=domains,
            allowed_methods=methods,
            allow_loopback=allow_loopback,
            resolve_dns=resolve_dns,
            resolver=dns_resolver,
        )
        if not decision.allowed:
            raise BoundaryViolation(f"web_fetch blocked by egress policy: {decision.reason}")

        redirect_handler = _GuardedRedirectHandler(
            allowed_domains=domains,
            allowed_methods=methods,
            allow_loopback=allow_loopback,
            resolve_dns=resolve_dns,
            dns_resolver=dns_resolver,
        )
        opener = urllib.request.build_opener(redirect_handler)
        request = urllib.request.Request(
            url,
            method=method,
            headers={"User-Agent": "Daedalus-Dots/0.3"},
        )
        try:
            with opener.open(request, timeout=timeout_sec) as response:
                raw = response.read(limit + 1)
                status = getattr(response, "status", 200)
                content_type = response.headers.get("Content-Type", "")
        except BoundaryViolation:
            raise
        except (urllib.error.URLError, OSError) as error:
            return ToolResult(
                call_id="",
                tool_name="web_fetch",
                ok=False,
                error=f"web_fetch failed: {error}",
                tainted=True,
            )

        truncated = len(raw) > limit
        text = raw[:limit].decode("utf-8", errors="replace")
        return ToolResult(
            call_id="",
            tool_name="web_fetch",
            ok=True,
            output=text,
            tainted=True,
            truncated=truncated,
            extra={"status": status, "content_type": content_type, "url": url},
        )

    registry.register(
        ToolSpec(
            name="web_fetch",
            description=(
                "Fetch content from an allowlisted HTTP/HTTPS URL. Output is always marked tainted to defend against indirect prompt injection."
            ),
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": {"type": "string", "minLength": 8, "maxLength": 2048},
                    "method": {"type": "string", "enum": ["GET", "HEAD"]},
                    "max_bytes": {"type": "integer", "minimum": 128, "maximum": 1_000_000},
                },
                "additionalProperties": False,
            },
            produces_tainted_output=True,
            requires_network=True,
        ),
        _handle_web_fetch,
        replace_existing=True,
    )
