"""Built-in web fetch tool with per-hop redirect SSRF protection and mandatory tainting."""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from html.parser import HTMLParser
from typing import Any, ClassVar

from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.security.egress import check_egress


class _CleanHtmlExtractor(HTMLParser):
    """Pure stdlib HTML-to-Markdown content purifier stripping navigation, scripts, styles & SVG."""

    _DROP_TAGS = frozenset({"script", "style", "noscript", "svg", "nav", "footer", "aside", "iframe", "template", "head"})
    _HEADING_TAGS: ClassVar[dict[str, str]] = {"h1": "# ", "h2": "## ", "h3": "### ", "h4": "#### ", "h5": "##### ", "h6": "###### "}
    _BLOCK_TAGS = frozenset({"p", "div", "section", "article", "main", "header", "blockquote", "tr", "pre"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._drop_stack: list[str] = []
        self._parts: list[str] = []
        self._link_href: str = ""
        self._link_buf: list[str] = []
        self._in_link: bool = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        if low in self._DROP_TAGS:
            self._drop_stack.append(low)
            return
        if self._drop_stack:
            return
        if low in self._HEADING_TAGS:
            self._parts.append("\n\n" + self._HEADING_TAGS[low])
        elif low == "li":
            self._parts.append("\n- ")
        elif low == "br":
            self._parts.append("\n")
        elif low in self._BLOCK_TAGS:
            self._parts.append("\n\n")
        elif low == "a":
            href = ""
            for k, v in attrs:
                if k.lower() == "href" and v:
                    cand = v.strip()
                    low_c = cand.lower()
                    if low_c.startswith(("http://", "https://")):
                        href = cand
                    break
            self._in_link = True
            self._link_href = href
            self._link_buf = []

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if self._drop_stack:
            if low == self._drop_stack[-1]:
                self._drop_stack.pop()
            elif low in self._drop_stack:
                while self._drop_stack and self._drop_stack[-1] != low:
                    self._drop_stack.pop()
                if self._drop_stack:
                    self._drop_stack.pop()
            return
        if low == "a" and self._in_link:
            label = re.sub(r"\s+", " ", "".join(self._link_buf)).strip()
            if label:
                if self._link_href and self._link_href != label:
                    self._parts.append(f"[{label}]({self._link_href})")
                else:
                    self._parts.append(label)
            self._in_link = False
            self._link_href = ""
            self._link_buf = []
        elif low in self._HEADING_TAGS or low in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._drop_stack or not data:
            return
        if self._in_link:
            self._link_buf.append(data)
        else:
            self._parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Strip HTML comments completely.
        return

    def render(self) -> str:
        raw = "".join(self._parts).replace("\r\n", "\n").replace("\r", "\n")
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.split("\n")]
        out: list[str] = []
        prev_blank = True
        for ln in lines:
            if not ln:
                if not prev_blank:
                    out.append("")
                    prev_blank = True
                continue
            out.append(ln)
            prev_blank = False
        return "\n".join(out).strip()


def clean_html_to_markdown(html_text: str) -> str:
    """Convert raw HTML into noise-free Markdown text using only stdlib `html.parser`."""
    parser = _CleanHtmlExtractor()
    parser.feed(html_text)
    parser.close()
    return parser.render()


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
        extract_mode = str(args.get("extract_mode", "clean")).strip().lower()
        if extract_mode not in {"clean", "raw"}:
            extract_mode = "clean"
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
        raw_text = raw[:limit].decode("utf-8", errors="replace")
        raw_bytes_len = len(raw[:limit])
        is_html = "html" in content_type.lower() or raw_text.lstrip().lower().startswith(("<!doctype html", "<html"))
        text = clean_html_to_markdown(raw_text) if extract_mode == "clean" and is_html else raw_text
        return ToolResult(
            call_id="",
            tool_name="web_fetch",
            ok=True,
            output=text,
            tainted=True,
            truncated=truncated,
            extra={
                "status": status,
                "content_type": content_type,
                "url": url,
                "extract_mode": extract_mode,
                "raw_bytes": raw_bytes_len,
                "cleaned_bytes": len(text.encode("utf-8")),
            },
        )

    registry.register(
        ToolSpec(
            name="web_fetch",
            description=(
                "Fetch content from an allowlisted HTTP/HTTPS URL. Supports extract_mode='clean' "
                "(default HTML body purification) or 'raw'. Output is always marked tainted to defend "
                "against indirect prompt injection."
            ),
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": {"type": "string", "minLength": 8, "maxLength": 2048},
                    "method": {"type": "string", "enum": ["GET", "HEAD"]},
                    "max_bytes": {"type": "integer", "minimum": 128, "maximum": 1_000_000},
                    "extract_mode": {"type": "string", "enum": ["clean", "raw"]},
                },
                "additionalProperties": False,
            },
            produces_tainted_output=True,
            requires_network=True,
        ),
        _handle_web_fetch,
        replace_existing=True,
    )
