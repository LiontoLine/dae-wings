"""Phase 3 tests: async notification channels (macOS notify, signed webhook, fault isolation)."""

from __future__ import annotations

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from daedalus.harness.channels import (
    ChannelDispatcher,
    DeliveryReceipt,
    MacOSNotifyChannel,
    MemoryChannel,
    NotificationMessage,
    NotificationSeverity,
    WebhookChannel,
)
from daedalus.harness.channels.webhook import compute_webhook_signature


def test_notification_message_sanitizes_secrets_and_caps_length() -> None:
    """Credentials and giant raw bodies must never leak into OS banners or webhooks."""
    msg = NotificationMessage(
        severity=NotificationSeverity.APPROVAL_REQUIRED,
        title="Approval needed with key sk-abcdefghijklmnopqrstuvwxyz012345 " + ("A" * 200),
        summary="Bearer token ghp_1234567890abcdefghijklmnopqrstuvwxyz0123 " + ("B" * 500),
        mission_id="mis_1",
        outbox_id="ob_1",
        risk_level="privileged_irreversible",
        tainted=True,
    )
    safe = msg.sanitized()
    assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in safe.title
    assert "ghp_1234567890abcdefghijklmnopqrstuvwxyz0123" not in safe.summary
    assert len(safe.title) <= 120
    assert len(safe.summary) <= 320


def test_macos_notify_channel_escapes_applescript_and_handles_failures() -> None:
    """MacOSNotifyChannel escapes quotes, skips on non-darwin, and never raises on error."""
    captured: list[list[str]] = []

    def _ok_runner(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        del timeout
        captured.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    ch = MacOSNotifyChannel(enabled=True, platform="darwin", runner=_ok_runner)
    msg = NotificationMessage(
        severity=NotificationSeverity.APPROVAL_REQUIRED,
        title='Dots "Alert" \\ Test',
        summary='Review tool "send_email" with sk-abcdefghijklmnopqrstuvwxyz012345',
        risk_level="external_mutating",
        tainted=True,
        action_url="http://127.0.0.1:8787/dots?mission=m1",
    )
    receipt = ch.send(msg)
    assert receipt.ok and not receipt.skipped
    assert len(captured) == 1
    assert captured[0][0] == "/usr/bin/osascript"
    script = captured[0][2]
    assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in script
    assert "TAINTED" in script
    assert '\\"Alert\\"' in script

    # Non-darwin host skips cleanly.
    linux_ch = MacOSNotifyChannel(enabled=True, platform="linux", runner=_ok_runner)
    skip_receipt = linux_ch.send(msg)
    assert skip_receipt.ok and skip_receipt.skipped

    # Subprocess timeout returns failed receipt without raising.
    def _timeout_runner(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, timeout)

    fail_ch = MacOSNotifyChannel(enabled=True, platform="darwin", runner=_timeout_runner)
    fail_receipt = fail_ch.send(msg)
    assert not fail_receipt.ok and "osascript failed" in fail_receipt.detail


def test_webhook_channel_enforces_egress_signs_hmac_and_dispatcher_isolates_faults() -> None:
    """Webhook blocks SSRF, signs valid loopback payloads with HMAC-SHA256, and isolates faults."""
    # 1. SSRF / non-allowlisted webhook blocked before touching the network.
    ssrf_ch = WebhookChannel(
        url="http://169.254.169.254/latest/meta-data/",
        allowed_domains=("hooks.example.com",),
    )
    blocked = ssrf_ch.send(NotificationMessage(title="Alert", summary="Test"))
    assert not blocked.ok and "egress policy" in blocked.detail

    # 2. Allowlisted loopback webhook verifies HMAC signature and redacted JSON payload.
    received: list[tuple[dict[str, str], bytes]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((dict(self.headers), body))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        secret = "dots-webhook-test-secret-012345"
        wh = WebhookChannel(
            url=f"http://127.0.0.1:{port}/hook",
            allowed_domains=("127.0.0.1",),
            allow_loopback=True,
            signing_secret=secret,
        )
        mem = MemoryChannel()

        class _ExplodingChannel:
            name = "exploding"
            enabled = True

            def send(self, message: NotificationMessage) -> DeliveryReceipt:
                del message
                raise RuntimeError("network stack exploded with sk-abcdefghijklmnopqrstuvwxyz012345")

        dispatcher = ChannelDispatcher(channels=(_ExplodingChannel(), wh, mem))
        receipts = dispatcher.notify(
            NotificationMessage(
                severity=NotificationSeverity.APPROVAL_REQUIRED,
                title="Need approval",
                summary="Outbox waiting; never leak sk-abcdefghijklmnopqrstuvwxyz012345",
                mission_id="mis_9",
                outbox_id="ob_9",
            )
        )
        assert len(receipts) == 3
        assert not receipts[0].ok
        assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in receipts[0].detail
        assert receipts[1].ok and receipts[1].detail == "HTTP 200"
        assert receipts[2].ok and len(mem.messages) == 1

        assert len(received) == 1
        hdrs, raw_body = received[0]
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        ts = lower_hdrs["x-dots-timestamp"]
        sig = lower_hdrs["x-dots-signature"]
        assert sig == compute_webhook_signature(secret, ts, raw_body)
        parsed = json.loads(raw_body.decode("utf-8"))
        assert parsed["mission_id"] == "mis_9"
        assert "sk-abcdefghijklmnopqrstuvwxyz012345" not in parsed["summary"]
    finally:
        server.shutdown()
        server.server_close()
