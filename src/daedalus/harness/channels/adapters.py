"""Zero-SDK collaboration channel adapters and HMAC replay-protected callback verification.

Implements P2-REQ-08 / Spec v2 Appendix A.7 using Python stdlib only:
- Feishu, DingTalk, WeCom, Slack HTTP card channels (egress-guarded, no 3xx redirect)
- SMTP TLS email channel (`ssl.create_default_context()`)
- Cross-platform desktop notification channel
- Canonical HMAC-SHA256 callback verification with <=300s timestamp window and SQLite
  `callback_nonces` atomic replay rejection.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import smtplib
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from contextlib import suppress
from email.message import EmailMessage
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.channels.base import DeliveryReceipt, NotificationMessage
from daedalus.harness.channels.macos_notify import MacOSNotifyChannel
from daedalus.harness.channels.webhook import _open_no_redirect
from daedalus.infrastructure.keychain import QuietHoursPolicy
from daedalus.infrastructure.redact import REDACTED, redact, redact_text
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.security.egress import check_egress


class CallbackAuthError(DaedalusError):
    code = "callback_auth_failed"


class CallbackReplayError(DaedalusError):
    code = "callback_replay_detected"


def compute_callback_signature(secret: str, timestamp: str, nonce: str, raw_body: bytes) -> str:
    """Exact Appendix A.7 formula: `sha256=<hmac(secret, f'{ts}.{nonce}.' + raw_body)>`."""
    prefix = f"{timestamp}.{nonce}.".encode()
    mac = hmac.new(secret.encode("utf-8"), prefix + bytes(raw_body), hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_callback_request(
    *,
    secret: str,
    timestamp: str,
    nonce: str,
    signature: str,
    raw_body: bytes,
    store: EventStore,
    channel: str = "webhook",
    max_skew_sec: int = 300,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Fail-closed HMAC + timestamp skew + SQLite nonce deduplication verification."""
    clean_secret = str(secret or "")
    clean_ts = str(timestamp or "").strip()
    clean_nonce = str(nonce or "").strip()
    clean_sig = str(signature or "").strip()
    if not clean_secret.strip():
        raise CallbackAuthError("callback signing secret not configured")
    if not clean_ts or not clean_nonce or not clean_sig:
        raise CallbackAuthError("missing required callback signature headers")
    if len(clean_nonce) > 200:
        raise CallbackAuthError("callback nonce exceeds length limit")
    try:
        ts_val = float(clean_ts)
    except ValueError as err:
        raise CallbackAuthError("invalid callback timestamp") from err
    if not math.isfinite(ts_val):
        raise CallbackAuthError("invalid callback timestamp")
    current_ts = float(now_ts) if now_ts is not None else time.time()
    effective_skew = min(max(1, int(max_skew_sec)), 300)
    if abs(current_ts - ts_val) > effective_skew:
        raise CallbackAuthError("callback timestamp outside allowed skew window")

    expected = compute_callback_signature(clean_secret, clean_ts, clean_nonce, bytes(raw_body))
    if not hmac.compare_digest(expected, clean_sig):
        raise CallbackAuthError("callback HMAC signature mismatch")

    body_sha = hashlib.sha256(bytes(raw_body)).hexdigest()
    now_iso = utc_now()
    clean_channel = str(channel or "webhook").strip()[:64]
    try:
        with store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO callback_nonces (nonce, channel, timestamp_sec, body_sha256, received_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (clean_nonce, clean_channel, int(ts_val), body_sha, now_iso),
            )
    except sqlite3.IntegrityError as err:
        raise CallbackReplayError(f"replayed callback nonce: {clean_nonce}") from err

    return {
        "verified": True,
        "channel": clean_channel,
        "nonce": clean_nonce,
        "timestamp": clean_ts,
        "body_sha256": body_sha,
    }


def record_channel_delivery_log(
    store: EventStore,
    *,
    channel: str,
    direction: str,
    status: str,
    summary: str = "",
    tainted: bool = False,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist a redacted channel delivery/callback audit log entry."""
    log_id = new_id("chlog")
    now = utc_now()
    safe_summary = redact_text(str(summary or ""))[:400]
    safe_meta = redact(dict(metadata or {}))
    with store.transaction() as connection:
        connection.execute(
            """
            INSERT INTO channel_delivery_logs (
                log_id, channel, direction, status, tainted, summary, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log_id,
                str(channel or "")[:64],
                str(direction or "outbound")[:24],
                str(status or "")[:40],
                1 if tainted else 0,
                safe_summary,
                json.dumps(safe_meta, ensure_ascii=False, sort_keys=True),
                now,
            ),
        )
    return {
        "log_id": log_id,
        "channel": str(channel or "")[:64],
        "direction": str(direction or "outbound")[:24],
        "status": str(status or "")[:40],
        "tainted": bool(tainted),
        "summary": safe_summary,
        "metadata": safe_meta,
        "created_at": now,
    }


def list_channel_delivery_logs(store: EventStore, *, channel: str = "", limit: int = 50) -> list[dict[str, Any]]:
    capped = max(1, min(int(limit), 200))
    clean_ch = str(channel or "").strip()
    if clean_ch:
        rows = store.connection.execute(
            "SELECT * FROM channel_delivery_logs WHERE channel = ? ORDER BY created_at DESC LIMIT ?",
            (clean_ch, capped),
        ).fetchall()
    else:
        rows = store.connection.execute(
            "SELECT * FROM channel_delivery_logs ORDER BY created_at DESC LIMIT ?",
            (capped,),
        ).fetchall()
    out: list[dict[str, Any]] = []
    for row in rows:
        data = dict(row)
        try:
            meta = json.loads(str(data.get("metadata_json") or "{}"))
        except ValueError:
            meta = {}
        out.append(
            {
                "log_id": str(data["log_id"]),
                "channel": str(data["channel"]),
                "direction": str(data["direction"]),
                "status": str(data["status"]),
                "tainted": bool(data["tainted"]),
                "summary": redact_text(str(data.get("summary") or "")),
                "metadata": redact(meta) if isinstance(meta, dict) else {},
                "created_at": str(data.get("created_at") or ""),
            }
        )
    return out


class _HttpCardChannelBase:
    name: str = "card"

    def __init__(
        self,
        webhook_url: str,
        *,
        allowed_domains: Sequence[str] = (),
        allow_loopback: bool = False,
        quiet_hours: QuietHoursPolicy | None = None,
        timeout_sec: float = 5.0,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        enabled: bool | None = None,
    ) -> None:
        self.webhook_url = str(webhook_url or "").strip()
        self.allowed_domains = tuple(allowed_domains)
        self.allow_loopback = bool(allow_loopback)
        self.quiet_hours = quiet_hours
        self.timeout_sec = max(0.5, float(timeout_sec))
        self._dns_resolver = dns_resolver
        self.enabled = bool(self.webhook_url) if enabled is None else bool(enabled)

    def _build_payload(self, safe: NotificationMessage) -> dict[str, Any]:
        raise NotImplementedError

    def _post_url(self) -> str:
        return self.webhook_url

    def _scrub_detail(self, text: str) -> str:
        out = str(text or "")
        sec = getattr(self, "_signing_secret", "")
        if sec:
            out = out.replace(sec, REDACTED)
        if "?" in self.webhook_url:
            base, query = self.webhook_url.split("?", 1)
            if query:
                out = out.replace(query, REDACTED)
            if self.webhook_url in out:
                out = out.replace(self.webhook_url, f"{base}?{REDACTED}")
        return redact_text(out)

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        safe = message.sanitized()
        if not self.enabled or not self.webhook_url:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail=f"{self.name} disabled or unconfigured",
                notification_id=safe.notification_id,
            )
        if self.quiet_hours is not None and self.quiet_hours.should_defer(safe.severity.value):
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="deferred_by_quiet_hours",
                notification_id=safe.notification_id,
            )
        target_url = self._post_url()
        egress = check_egress(
            target_url,
            method="POST",
            allowed_domains=self.allowed_domains,
            allowed_methods=("POST",),
            allow_loopback=self.allow_loopback,
            resolve_dns=True,
            resolver=self._dns_resolver,
        )
        if not egress.allowed:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=self._scrub_detail(f"{self.name} blocked by egress policy: {egress.reason}"),
                notification_id=safe.notification_id,
            )
        body = json.dumps(self._build_payload(safe), ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            target_url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "Daedalus-Dots/0.9"},
            method="POST",
        )
        started = time.monotonic()
        try:
            with _open_no_redirect(req, timeout=self.timeout_sec) as resp:
                status = int(getattr(resp, "status", 200))
                resp.read(1024)
        except (urllib.error.URLError, OSError, TimeoutError) as err:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=self._scrub_detail(f"{self.name} delivery failed: {err}"),
                latency_ms=int((time.monotonic() - started) * 1000),
                notification_id=safe.notification_id,
            )
        return DeliveryReceipt(
            channel_name=self.name,
            ok=200 <= status < 300,
            detail=f"HTTP {status}",
            latency_ms=int((time.monotonic() - started) * 1000),
            notification_id=safe.notification_id,
        )


class FeishuCardChannel(_HttpCardChannelBase):
    name = "feishu"

    def __init__(
        self,
        webhook_url: str,
        *,
        signing_secret: str = "",
        allowed_domains: Sequence[str] = (),
        allow_loopback: bool = False,
        quiet_hours: QuietHoursPolicy | None = None,
        timeout_sec: float = 5.0,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        super().__init__(
            webhook_url,
            allowed_domains=allowed_domains,
            allow_loopback=allow_loopback,
            quiet_hours=quiet_hours,
            timeout_sec=timeout_sec,
            dns_resolver=dns_resolver,
        )
        self._signing_secret = str(signing_secret or "")

    def _build_payload(self, safe: NotificationMessage) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {"title": {"tag": "plain_text", "content": safe.title}},
                "elements": [{"tag": "markdown", "content": safe.summary}],
            },
        }
        if self._signing_secret:
            ts = str(int(time.time()))
            string_to_sign = f"{ts}\n{self._signing_secret}".encode()
            sign = base64.b64encode(hmac.new(string_to_sign, b"", hashlib.sha256).digest()).decode("ascii")
            payload["timestamp"] = ts
            payload["sign"] = sign
        return payload


class DingTalkCardChannel(_HttpCardChannelBase):
    name = "dingtalk"

    def __init__(
        self,
        webhook_url: str,
        *,
        signing_secret: str = "",
        allowed_domains: Sequence[str] = (),
        allow_loopback: bool = False,
        quiet_hours: QuietHoursPolicy | None = None,
        timeout_sec: float = 5.0,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        super().__init__(
            webhook_url,
            allowed_domains=allowed_domains,
            allow_loopback=allow_loopback,
            quiet_hours=quiet_hours,
            timeout_sec=timeout_sec,
            dns_resolver=dns_resolver,
        )
        self._signing_secret = str(signing_secret or "")

    def _post_url(self) -> str:
        if not self._signing_secret:
            return self.webhook_url
        ts_ms = str(int(time.time() * 1000))
        msg = f"{ts_ms}\n{self._signing_secret}".encode()
        sign = base64.b64encode(hmac.new(self._signing_secret.encode("utf-8"), msg, hashlib.sha256).digest()).decode("ascii")
        sep = "&" if "?" in self.webhook_url else "?"
        return f"{self.webhook_url}{sep}timestamp={urllib.parse.quote(ts_ms)}&sign={urllib.parse.quote(sign)}"

    def _build_payload(self, safe: NotificationMessage) -> dict[str, Any]:
        return {
            "msgtype": "actionCard",
            "actionCard": {
                "title": safe.title,
                "text": safe.summary,
            },
        }


class WeComCardChannel(_HttpCardChannelBase):
    name = "wecom"

    def _build_payload(self, safe: NotificationMessage) -> dict[str, Any]:
        return {
            "msgtype": "markdown",
            "markdown": {"content": f"**{safe.title}**\n{safe.summary}"},
        }


class SlackCardChannel(_HttpCardChannelBase):
    name = "slack"

    def _build_payload(self, safe: NotificationMessage) -> dict[str, Any]:
        return {
            "text": f"{safe.title}: {safe.summary}",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": safe.title}},
                {"type": "section", "text": {"type": "mrkdwn", "text": safe.summary}},
            ],
        }


class SmtpEmailChannel:
    """Zero-SDK SMTP TLS notification channel (`ssl.create_default_context()`)."""

    name = "smtp"

    def __init__(
        self,
        host: str,
        port: int = 587,
        *,
        username: str = "",
        password: str = "",
        from_addr: str = "",
        to_addrs: Sequence[str] = (),
        use_tls: bool = True,
        allowed_domains: Sequence[str] = (),
        allow_loopback: bool = False,
        quiet_hours: QuietHoursPolicy | None = None,
        timeout_sec: float = 10.0,
    ) -> None:
        self.host = str(host or "").strip()
        self.port = int(port)
        self.username = str(username or "")
        self._password = str(password or "")
        self.from_addr = str(from_addr or "")
        self.to_addrs = tuple(str(a).strip() for a in to_addrs if str(a).strip())
        self.use_tls = bool(use_tls)
        self.allowed_domains = tuple(allowed_domains)
        self.allow_loopback = bool(allow_loopback)
        self.quiet_hours = quiet_hours
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.enabled = bool(self.host and self.to_addrs)

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        safe = message.sanitized()
        if not self.enabled:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="smtp disabled or unconfigured",
                notification_id=safe.notification_id,
            )
        if self.quiet_hours is not None and self.quiet_hours.should_defer(safe.severity.value):
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="deferred_by_quiet_hours",
                notification_id=safe.notification_id,
            )
        # Validate target host via egress guard before opening socket.
        host_for_url = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        egress = check_egress(
            f"https://{host_for_url}:{self.port}/",
            method="GET",
            allowed_domains=self.allowed_domains,
            allow_loopback=self.allow_loopback,
            resolve_dns=True,
        )
        if not egress.allowed:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=f"smtp blocked by egress policy: {egress.reason}",
                notification_id=safe.notification_id,
            )
        msg = EmailMessage()
        msg["Subject"] = safe.title
        msg["From"] = self.from_addr or self.username or "dae-wings@localhost"
        msg["To"] = ", ".join(self.to_addrs)
        msg.set_content(safe.summary)
        started = time.monotonic()
        try:
            ctx = ssl.create_default_context()
            if self.port == 465 and self.use_tls:
                with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout_sec, context=ctx) as smtp:
                    if self.username and self._password:
                        smtp.login(self.username, self._password)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=self.timeout_sec) as smtp:
                    if self.use_tls:
                        smtp.starttls(context=ctx)
                    if self.username and self._password:
                        smtp.login(self.username, self._password)
                    smtp.send_message(msg)
        except (OSError, smtplib.SMTPException, ssl.SSLError) as err:
            detail_raw = str(err)
            if self._password:
                detail_raw = detail_raw.replace(self._password, REDACTED)
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=f"smtp delivery failed: {redact_text(detail_raw)}",
                latency_ms=int((time.monotonic() - started) * 1000),
                notification_id=safe.notification_id,
            )
        return DeliveryReceipt(
            channel_name=self.name,
            ok=True,
            detail="smtp sent",
            latency_ms=int((time.monotonic() - started) * 1000),
            notification_id=safe.notification_id,
        )


class DesktopNotifyChannel:
    """Cross-platform desktop notification adapter respecting Quiet Hours."""

    name = "desktop"

    def __init__(self, *, enabled: bool = True, quiet_hours: QuietHoursPolicy | None = None) -> None:
        self.enabled = bool(enabled)
        self.quiet_hours = quiet_hours
        self._macos = MacOSNotifyChannel(enabled=self.enabled)

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        safe = message.sanitized()
        if not self.enabled:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="desktop notify disabled",
                notification_id=safe.notification_id,
            )
        if self.quiet_hours is not None and self.quiet_hours.should_defer(safe.severity.value):
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="deferred_by_quiet_hours",
                notification_id=safe.notification_id,
            )
        with suppress(Exception):
            rec = self._macos.send(safe)
            return DeliveryReceipt(
                channel_name=self.name,
                ok=rec.ok,
                skipped=rec.skipped,
                detail=rec.detail,
                latency_ms=rec.latency_ms,
                notification_id=safe.notification_id,
            )
        return DeliveryReceipt(
            channel_name=self.name,
            ok=True,
            skipped=True,
            detail="desktop notify unavailable",
            notification_id=safe.notification_id,
        )
