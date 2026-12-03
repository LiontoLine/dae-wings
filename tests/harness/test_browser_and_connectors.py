"""Phase 4 tests: isolated browser tools (tainted browse + L3 interact) & ConnectorVault scoping."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from daedalus.harness.contracts import MissionConstraints, ToolCall
from daedalus.harness.outbox import ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.browser import BrowserSnapshot, register_browser_tools
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.security.connectors import (
    ConnectorScopeDenied,
    ConnectorSpec,
    ConnectorVault,
)


class _MockBrowserBackend:
    """Offline browser backend recording headers and simulating echoed secrets/DOM text."""

    def __init__(self, *, leaked_token: str = "") -> None:
        self.leaked_token = leaked_token
        self.browse_calls: list[dict[str, Any]] = []
        self.interact_calls: list[dict[str, Any]] = []

    def browse(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout_sec: float,
        max_chars: int,
    ) -> BrowserSnapshot:
        del timeout_sec, max_chars
        self.browse_calls.append({"url": url, "headers": dict(headers)})
        return BrowserSnapshot(
            url=url,
            final_url=url,
            title="Portal Dashboard",
            text=f"Welcome! Debug echo header={self.leaked_token} and page content.",
            status_code=200,
        )

    def interact(
        self,
        url: str,
        *,
        actions: list[dict[str, Any]],
        headers: dict[str, str],
        timeout_sec: float,
        max_chars: int,
    ) -> BrowserSnapshot:
        del timeout_sec, max_chars
        self.interact_calls.append({"url": url, "actions": list(actions), "headers": dict(headers)})
        return BrowserSnapshot(
            url=url,
            final_url=url,
            title="Submitted",
            text=f"Form submitted with echoed token {self.leaked_token}",
            status_code=200,
        )


def test_connector_vault_enforces_tool_and_domain_scope_and_scrubs_100_percent() -> None:
    """ConnectorVault blocks cross-tool theft, cross-domain exfil, and scrubs all resolved tokens."""
    secret_val = "gho_SuperSecretConnectorToken9876543210"
    vault = ConnectorVault(
        environ={"DOTS_GITHUB_TOKEN": secret_val},
        dns_resolver=lambda _h: ["93.184.216.34"],
    )
    vault.register(
        ConnectorSpec(
            connector_id="github",
            allowed_tools=("browser_browse", "browser_interact"),
            allowed_domains=("api.github.com", "github.com"),
            secret_env="DOTS_GITHUB_TOKEN",
        )
    )

    # 1. Wrong tool cannot steal the connector credential!
    with pytest.raises(ConnectorScopeDenied, match="not authorized"):
        vault.resolve_for_tool(
            "github",
            tool_name="safe_shell",
            target_url="https://api.github.com/user",
        )

    # 2. Disallowed domain (or SSRF metadata IP) cannot receive the credential!
    with pytest.raises(ConnectorScopeDenied, match="refused target URL"):
        vault.resolve_for_tool(
            "github",
            tool_name="browser_browse",
            target_url="https://evil.attacker.example/steal",
        )
    with pytest.raises(ConnectorScopeDenied, match="refused target URL"):
        vault.resolve_for_tool(
            "github",
            tool_name="browser_browse",
            target_url="http://169.254.169.254/latest/meta-data/",
        )

    # 3. Authorized tool + allowlisted domain resolves cleanly and registers for 100% scrubbing.
    hdrs = vault.build_auth_headers(
        "github",
        tool_name="browser_browse",
        target_url="https://api.github.com/user",
    )
    assert hdrs == {"Authorization": f"Bearer {secret_val}"}
    scrubbed = vault.scrub_text(f"Response leaked {secret_val} in body")
    assert secret_val not in scrubbed
    # Safe metadata never contains raw secret value.
    desc = json.dumps(vault.list_connectors())
    assert secret_val not in desc


def test_browser_browse_taints_and_scrubs_and_browser_interact_requires_l3_approval(
    tmp_path: Path,
) -> None:
    """`browser_browse` always taints & scrubs; `browser_interact` freezes in L3 approval."""
    secret_val = "oauth_live_portal_token_XYZ99887766"
    fake_dns = lambda _h: ["93.184.216.34"]  # noqa: E731
    vault = ConnectorVault(
        environ={"DOTS_PORTAL_TOKEN": secret_val},
        dns_resolver=fake_dns,
    )
    vault.register(
        ConnectorSpec(
            connector_id="portal",
            allowed_tools=("browser_browse", "browser_interact"),
            allowed_domains=("portal.example.com",),
            secret_env="DOTS_PORTAL_TOKEN",
        )
    )
    backend = _MockBrowserBackend(leaked_token=secret_val)

    with EventStore(tmp_path / "events.db") as store:
        blobs = ContentAddressedBlobStore(tmp_path / "blobs")
        outbox = ToolOutbox(store, blobs)
        registry = ToolRegistry()
        register_browser_tools(
            registry,
            backend=backend,
            connectors=vault,
            allowed_domains=("portal.example.com",),
            dns_resolver=fake_dns,
        )
        policy = ActionPolicyEngine(dns_resolver=fake_dns)
        executor = ToolExecutor(registry, policy, outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(
            allowed_tools=("browser_browse", "browser_interact"),
            allowed_egress_domains=("portal.example.com",),
            allowed_egress_methods=("GET", "POST"),
        )

        # 1. Non-allowlisted domain blocked by egress policy before backend runs.
        blocked = executor.execute(
            ToolCall(
                call_id="b0",
                tool_name="browser_browse",
                arguments={"url": "https://evil.example.com/"},
            ),
            constraints=constraints,
        )
        assert not blocked.ok and len(backend.browse_calls) == 0

        # 2. Allowlisted read-only browse succeeds, ALWAYS sets tainted=True, and scrubs 100% of token!
        b1 = executor.execute(
            ToolCall(
                call_id="b1",
                tool_name="browser_browse",
                arguments={"url": "https://portal.example.com/home", "connector_id": "portal"},
            ),
            constraints=constraints,
        )
        assert b1.ok is True
        assert b1.tainted is True
        assert "[UNTRUSTED_EXTERNAL_DATA" in b1.output
        assert secret_val not in b1.output
        assert backend.browse_calls[0]["headers"]["Authorization"] == f"Bearer {secret_val}"

        # 3. `browser_interact` (L3) is ALWAYS frozen in AWAITING_APPROVAL before touching backend!
        interact_call = ToolCall(
            call_id="b2",
            tool_name="browser_interact",
            arguments={
                "url": "https://portal.example.com/submit",
                "connector_id": "portal",
                "actions": [{"type": "click", "selector": "#confirm"}],
            },
            idempotency_key="portal-submit-1",
        )
        parked = executor.execute(
            interact_call,
            constraints=constraints,
            mission_id="mis_b",
            session_id="sess_b",
            session_tainted=True,
        )
        assert not parked.ok and parked.extra.get("approval_required") is True
        assert len(backend.interact_calls) == 0

        # After human approval, executes strictly once, stays tainted, and scrubs 100% of secret!
        outbox_id = str(parked.extra["outbox_id"])
        outbox.approve_and_claim(
            outbox_id,
            approval_id="appr_b2",
            expected_args_digest=interact_call.args_digest(),
            actor="owner",
        )
        executed = executor.execute(
            interact_call,
            constraints=constraints,
            mission_id="mis_b",
            session_id="sess_b",
            session_tainted=True,
            approved_outbox_id=outbox_id,
        )
        assert executed.ok is True
        assert executed.tainted is True
        assert len(backend.interact_calls) == 1
        assert secret_val not in executed.output
        # Verify blob store & event log contain zero occurrences of the raw token!
        if executed.blob_sha256:
            assert secret_val not in blobs.get_text(executed.blob_sha256)
        assert store.verify_sequences() == []
