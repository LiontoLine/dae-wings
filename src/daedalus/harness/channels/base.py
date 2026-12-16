"""Base contracts and fault-isolated dispatcher for Dots notification channels.

Security & reliability invariants:
1. Every outgoing `NotificationMessage` is redacted via `redact_text` and strictly
   length-capped before any channel sees it, preventing secrets or raw untrusted
   webpage payloads from leaking to OS notification banners or external webhooks.
2. Channel failures or timeouts are always captured into `DeliveryReceipt` objects
   and NEVER raise into or block the main mission FSM / `AgentLoop`.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from daedalus.domain.ids import new_id, utc_now
from daedalus.infrastructure.redact import redact_text

MAX_TITLE_CHARS = 120
MAX_SUMMARY_CHARS = 320


class NotificationSeverity(StrEnum):
    INFO = "info"
    APPROVAL_REQUIRED = "approval_required"
    WARNING = "warning"
    ALERT = "alert"


@dataclass(frozen=True, slots=True)
class NotificationMessage:
    """Sanitized alert payload safe for OS banners, webhooks, or future chat bots."""

    title: str
    summary: str
    severity: NotificationSeverity = NotificationSeverity.INFO
    mission_id: str = ""
    outbox_id: str = ""
    risk_level: str = ""
    tainted: bool = False
    action_url: str = ""
    notification_id: str = field(default_factory=lambda: new_id("ntf"))
    created_at: str = field(default_factory=utc_now)

    def sanitized(self) -> NotificationMessage:
        """Return a redacted, bounded copy safe to transmit outside the process."""
        clean_title = " ".join(redact_text(str(self.title)).split())[:MAX_TITLE_CHARS]
        clean_summary = " ".join(redact_text(str(self.summary)).split())[:MAX_SUMMARY_CHARS]
        clean_url = redact_text(str(self.action_url).strip())[:300]
        return NotificationMessage(
            title=clean_title or "Dots Notification",
            summary=clean_summary,
            severity=self.severity,
            mission_id=str(self.mission_id)[:120],
            outbox_id=str(self.outbox_id)[:120],
            risk_level=str(self.risk_level)[:64],
            tainted=bool(self.tainted),
            action_url=clean_url,
            notification_id=self.notification_id,
            created_at=self.created_at,
        )

    def to_dict(self) -> dict[str, Any]:
        safe = self.sanitized()
        return {
            "notification_id": safe.notification_id,
            "severity": safe.severity.value,
            "title": safe.title,
            "summary": safe.summary,
            "mission_id": safe.mission_id,
            "outbox_id": safe.outbox_id,
            "risk_level": safe.risk_level,
            "tainted": safe.tainted,
            "action_url": safe.action_url,
            "created_at": safe.created_at,
        }


@dataclass(frozen=True, slots=True)
class DeliveryReceipt:
    channel_name: str
    ok: bool
    detail: str = ""
    skipped: bool = False
    latency_ms: int = 0
    notification_id: str = ""
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_name": self.channel_name,
            "ok": self.ok,
            "detail": redact_text(self.detail)[:240],
            "skipped": self.skipped,
            "latency_ms": self.latency_ms,
            "notification_id": self.notification_id,
            "created_at": self.created_at,
        }


class NotificationChannel(Protocol):
    name: str
    enabled: bool

    def send(self, message: NotificationMessage) -> DeliveryReceipt: ...


class MemoryChannel:
    """In-memory channel for offline inspection and deterministic testing."""

    def __init__(self, *, name: str = "memory", enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled
        self.messages: list[NotificationMessage] = []
        self._lock = threading.Lock()

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        if not self.enabled:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="channel disabled",
                notification_id=message.notification_id,
            )
        safe = message.sanitized()
        with self._lock:
            self.messages.append(safe)
        return DeliveryReceipt(
            channel_name=self.name,
            ok=True,
            detail="recorded in memory",
            notification_id=safe.notification_id,
        )


class ChannelDispatcher:
    """Fault-isolated fan-out dispatcher retaining a bounded recent receipt log."""

    def __init__(
        self,
        channels: Sequence[NotificationChannel] = (),
        *,
        max_receipts: int = 100,
    ) -> None:
        self._channels: list[NotificationChannel] = list(channels)
        self._receipts: list[DeliveryReceipt] = []
        self._max_receipts = max(10, int(max_receipts))
        self._lock = threading.RLock()

    def register(self, channel: NotificationChannel) -> None:
        with self._lock:
            self._channels = [c for c in self._channels if c.name != channel.name]
            self._channels.append(channel)

    def enabled_channel_names(self) -> list[str]:
        with self._lock:
            return [ch.name for ch in self._channels if bool(getattr(ch, "enabled", True))]

    def channels(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"name": ch.name, "enabled": bool(getattr(ch, "enabled", True))}
                for ch in self._channels
            ]

    def recent_receipts(self, *, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            items = self._receipts[-max(1, int(limit)) :]
            return [r.to_dict() for r in reversed(items)]

    def notify(
        self,
        message: NotificationMessage,
        *,
        exclude_channels: Sequence[str] | set[str] | frozenset[str] = (),
    ) -> list[DeliveryReceipt]:
        """Sanitize and deliver `message` across enabled non-excluded channels without ever raising."""
        safe = message.sanitized()
        excluded = {str(c).strip() for c in exclude_channels if str(c).strip()}
        with self._lock:
            targets = list(self._channels)

        receipts: list[DeliveryReceipt] = []
        for channel in targets:
            if channel.name in excluded:
                receipt = DeliveryReceipt(
                    channel_name=channel.name,
                    ok=True,
                    skipped=True,
                    detail="already_delivered",
                    notification_id=safe.notification_id,
                )
                receipts.append(receipt)
                continue
            if not getattr(channel, "enabled", True):
                receipt = DeliveryReceipt(
                    channel_name=channel.name,
                    ok=True,
                    skipped=True,
                    detail="disabled",
                    notification_id=safe.notification_id,
                )
                receipts.append(receipt)
                continue
            started = time.monotonic()
            try:
                receipt = channel.send(safe)
                if not receipt.notification_id:
                    receipt = DeliveryReceipt(
                        channel_name=receipt.channel_name or channel.name,
                        ok=receipt.ok,
                        detail=receipt.detail,
                        skipped=receipt.skipped,
                        latency_ms=receipt.latency_ms or int((time.monotonic() - started) * 1000),
                        notification_id=safe.notification_id,
                    )
            except Exception as error:  # noqa: BLE001 - notification faults never block state machine
                receipt = DeliveryReceipt(
                    channel_name=channel.name,
                    ok=False,
                    detail=f"channel_error: {redact_text(str(error))[:200]}",
                    latency_ms=int((time.monotonic() - started) * 1000),
                    notification_id=safe.notification_id,
                )
            receipts.append(receipt)

        with self._lock:
            self._receipts.extend(receipts)
            if len(self._receipts) > self._max_receipts:
                self._receipts = self._receipts[-self._max_receipts :]
        return receipts
