"""Egress-guarded, HMAC-SHA256-signed webhook channel for asynchronous Dots alerts.

Every outbound webhook URL passes `check_egress(...)` before opening a socket so even
notification endpoints cannot be abused for SSRF. When `signing_secret` (or `secret_env`)
is provided, payloads carry `X-Dots-Timestamp` and `X-Dots-Signature: sha256=<hex>` over
`f"{timestamp}.{canonical_json}"`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence

from daedalus.harness.channels.base import DeliveryReceipt, NotificationMessage
from daedalus.security.egress import check_egress


def compute_webhook_signature(secret: str, timestamp: str, body: bytes) -> str:
    """Compute canonical `sha256=<hex>` HMAC signature over `timestamp + '.' + body`."""
    mac = hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("utf-8") + b"." + body,
        hashlib.sha256,
    )
    return "sha256=" + mac.hexdigest()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects so webhook egress cannot pivot to internal/SSRF hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"webhook HTTP {code} redirect refused by egress policy",
            headers,
            fp,
        )


def _open_no_redirect(req: urllib.request.Request, *, timeout: float):
    return urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=timeout)


class WebhookChannel:
    """Zero-dependency HTTP POST webhook channel with egress allowlist & HMAC signing."""

    name = "webhook"

    def __init__(
        self,
        url: str = "",
        *,
        allowed_domains: Sequence[str] = (),
        allow_loopback: bool = False,
        signing_secret: str = "",
        secret_env: str = "",
        timeout_sec: float = 5.0,
        enabled: bool | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self.url = url.strip()
        self.allowed_domains = tuple(allowed_domains)
        self.allow_loopback = bool(allow_loopback)
        self._signing_secret = signing_secret
        self._secret_env = secret_env.strip()
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.enabled = bool(self.url) if enabled is None else bool(enabled)
        self._dns_resolver = dns_resolver

    def _resolve_secret(self) -> str:
        if self._signing_secret:
            return self._signing_secret
        if self._secret_env:
            return os.environ.get(self._secret_env, "")
        return ""

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        safe = message.sanitized()
        if not self.enabled or not self.url:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="webhook disabled or unconfigured",
                notification_id=safe.notification_id,
            )

        decision = check_egress(
            self.url,
            method="POST",
            allowed_domains=self.allowed_domains,
            allowed_methods=("POST",),
            allow_loopback=self.allow_loopback,
            resolve_dns=True,
            resolver=self._dns_resolver,
        )
        if not decision.allowed:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=f"webhook blocked by egress policy: {decision.reason}",
                notification_id=safe.notification_id,
            )

        payload_bytes = json.dumps(
            safe.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        ts = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Daedalus-Dots/0.3",
            "X-Dots-Notification-Id": safe.notification_id,
            "X-Dots-Timestamp": ts,
        }
        secret = self._resolve_secret()
        if secret:
            headers["X-Dots-Signature"] = compute_webhook_signature(secret, ts, payload_bytes)

        req = urllib.request.Request(self.url, data=payload_bytes, headers=headers, method="POST")
        started = time.monotonic()
        try:
            with _open_no_redirect(req, timeout=self.timeout_sec) as resp:
                status = int(getattr(resp, "status", 200))
                resp.read(1024)
        except (urllib.error.URLError, OSError, TimeoutError) as error:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=f"webhook delivery failed: {error}",
                latency_ms=int((time.monotonic() - started) * 1000),
                notification_id=safe.notification_id,
            )

        elapsed = int((time.monotonic() - started) * 1000)
        ok = 200 <= status < 300
        return DeliveryReceipt(
            channel_name=self.name,
            ok=ok,
            detail=f"HTTP {status}",
            latency_ms=elapsed,
            notification_id=safe.notification_id,
        )
