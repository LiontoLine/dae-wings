"""Zero-dependency macOS native notification channel using AppleScript (`osascript`).

Never uses a shell (`shell=False`), strictly escapes AppleScript literals, redacts all
secrets via `NotificationMessage.sanitized()`, and skips cleanly when disabled or running
on non-Darwin hosts.
"""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any

from daedalus.harness.channels.base import DeliveryReceipt, NotificationMessage

CommandRunner = Callable[[list[str], float], subprocess.CompletedProcess[str]]


def _escape_applescript(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")


def _default_runner(argv: list[str], timeout_sec: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )


class MacOSNotifyChannel:
    """Delivers redacted Dots approval/status alerts via macOS Notification Center."""

    name = "macos_notify"

    def __init__(
        self,
        *,
        enabled: bool = False,
        timeout_sec: float = 3.0,
        platform: str | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.enabled = bool(enabled)
        self.timeout_sec = max(0.5, float(timeout_sec))
        self._platform = platform if platform is not None else sys.platform
        self._runner = runner or _default_runner

    def build_script(self, message: NotificationMessage) -> str:
        safe = message.sanitized()
        subtitle = f"{safe.severity.value.upper()}"
        if safe.risk_level:
            subtitle += f" · {safe.risk_level}"
        if safe.tainted:
            subtitle += " · TAINTED"
        body = safe.summary
        if safe.action_url:
            body = f"{body} ({safe.action_url})" if body else safe.action_url
        return (
            f'display notification "{_escape_applescript(body[:240])}" '
            f'with title "{_escape_applescript(safe.title)}" '
            f'subtitle "{_escape_applescript(subtitle)}"'
        )

    def send(self, message: NotificationMessage) -> DeliveryReceipt:
        safe = message.sanitized()
        if not self.enabled:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail="macos_notify disabled",
                notification_id=safe.notification_id,
            )
        if self._platform != "darwin":
            return DeliveryReceipt(
                channel_name=self.name,
                ok=True,
                skipped=True,
                detail=f"unsupported platform {self._platform}",
                notification_id=safe.notification_id,
            )

        script = self.build_script(safe)
        started = time.monotonic()
        try:
            proc: Any = self._runner(["/usr/bin/osascript", "-e", script], self.timeout_sec)
        except (OSError, subprocess.SubprocessError) as error:
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=f"osascript failed: {error}",
                latency_ms=int((time.monotonic() - started) * 1000),
                notification_id=safe.notification_id,
            )

        elapsed = int((time.monotonic() - started) * 1000)
        if getattr(proc, "returncode", 1) != 0:
            stderr = str(getattr(proc, "stderr", "") or "").strip()[:180]
            return DeliveryReceipt(
                channel_name=self.name,
                ok=False,
                detail=f"osascript exit {proc.returncode}: {stderr}",
                latency_ms=elapsed,
                notification_id=safe.notification_id,
            )
        return DeliveryReceipt(
            channel_name=self.name,
            ok=True,
            detail="delivered via osascript",
            latency_ms=elapsed,
            notification_id=safe.notification_id,
        )
