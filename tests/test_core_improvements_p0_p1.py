"""Offline regression and security-foundation tests covering P0+P1 improvements (IMP-01 ~ IMP-10)."""

from __future__ import annotations

import ast
import http.server
import json
import os
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import BackupError, create_backup, restore_backup
from daedalus.application.identity import OwnerRegistry
from daedalus.application.preflight import run_preflight
from daedalus.config import Settings, WorkspaceSettings, load_settings
from daedalus.domain.identity import (
    InsufficientAuthority,
    OwnerRevoked,
    Role,
    SignatureMismatch,
    SignatureRequired,
)
from daedalus.domain.spec import BoundarySpec, MetaSpec, NetworkPolicy, RiskLevel
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import MemoryLayer, MissionConstraints, ToolCall
from daedalus.harness.memory import PersonalMemoryStore
from daedalus.harness.memory_nebula import build_memory_nebula
from daedalus.harness.mobile_bridge import MobileBridge
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.radar import ActivityRadar
from daedalus.harness.runtime import DotsRuntime, DotsRuntimeError, mobile_action_sign_subject
from daedalus.harness.share_service import build_work_brief
from daedalus.harness.tools.filesystem import SnapshotLedger, register_filesystem_tools
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.web import register_web_fetch_tool
from daedalus.harness.workspace import LocalDirWorkspace, SnapshotRecord
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.keychain import MacOSKeychain, SecureCredentialError
from daedalus.infrastructure.redact import (
    assert_clean,
    redact_text,
    register_secret_value,
    unregister_secret_value,
)
from daedalus.infrastructure.sandbox.base import Capability, IsolationReport
from daedalus.infrastructure.sandbox.container import ContainerDriver
from daedalus.infrastructure.sandbox.host import HostProcessDriver
from daedalus.infrastructure.sandbox.probe import DriverRegistry, IsolationUnavailable
from daedalus.infrastructure.sandbox.seatbelt import SeatbeltDriver
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.infrastructure.store.schema import SCHEMA_VERSION
from daedalus.infrastructure.vector_index import SQLiteVectorIndex, normalized
from daedalus.security.boundary import BoundaryGuard
from daedalus.security.connectors import ConnectorSpec, ConnectorVault
from daedalus.security.egress import check_egress
from daedalus.security.outbound import SecretInPayload, assert_outbound_clean
from daedalus.security.secrets import CapabilityDenied, SecretBroker
from daedalus.service.access import AccessControl, owner_headers
from daedalus.service.app import create_app
from daedalus.service.startup_manifest import CORE_SOURCE_FILES, collect_startup_source_sha256

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_auth_app(tmp_path: Path) -> tuple[Any, dict[str, str]]:
    """Create a FastAPI app with auth_required=True and return `(app, owner_headers)`."""
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = load_settings(workspace_root=str(ws), host="127.0.0.1", port=13475)
    settings = Settings(
        workspace=settings.workspace,
        quota=settings.quota,
        execution=settings.execution,
        policy=settings.policy,
        identity=settings.identity,
        service=type(settings.service)(
            host="127.0.0.1",
            port=13475,
            max_concurrent_runs=2,
            auth_required=True,
        ),
        providers=settings.providers,
        default_role=settings.default_role,
    )
    AccessControl(settings).save_password("CorrectHorseBatteryStaple!99")
    app = create_app(settings)
    headers = {**owner_headers(settings), "Origin": "http://testserver"}
    return app, headers


class _StubEncoder:
    """Deterministic offline embedding stub with orthogonal topic buckets."""

    model_id = "stub-offline-v1"

    def _vec(self, text: str) -> list[float]:
        low = text.lower()
        return normalized(
            [
                1.0 if any(k in low for k in ("deploy", "kubernetes", "release", "rollout")) else 0.05,
                1.0 if any(k in low for k in ("invoice", "budget", "finance", "quarterly")) else 0.05,
                1.0 if any(k in low for k in ("coffee", "espresso", "latte", "brew")) else 0.05,
                0.2,
            ]
        )

    def documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def query(self, text: str) -> list[float]:
        return self._vec(text)


# ---------------------------------------------------------------------------
# IMP-01: web_fetch redirect SSRF & DNS fail-closed
# ---------------------------------------------------------------------------


def test_imp01_egress_dns_fail_closed_and_cgnat_block() -> None:
    def _boom(_host: str) -> list[str]:
        raise OSError("dns unreachable")

    d_err = check_egress(
        "https://docs.example.com/guide",
        allowed_domains=("docs.example.com",),
        resolve_dns=True,
        resolver=_boom,
    )
    assert not d_err.allowed
    assert "DNS resolution failed" in d_err.reason

    d_empty = check_egress(
        "https://docs.example.com/guide",
        allowed_domains=("docs.example.com",),
        resolve_dns=True,
        resolver=lambda _h: [],
    )
    assert not d_empty.allowed
    assert "no addresses" in d_empty.reason

    d_cgnat = check_egress(
        "https://docs.example.com/guide",
        allowed_domains=("docs.example.com",),
        resolve_dns=True,
        resolver=lambda _h: ["100.64.0.12"],
    )
    assert not d_cgnat.allowed
    assert "100.64.0.12" in d_cgnat.reason

    d_invalid = check_egress(
        "https://docs.example.com/guide",
        allowed_domains=("docs.example.com",),
        resolve_dns=True,
        resolver=lambda _h: ["not-a-valid-ip"],
    )
    assert not d_invalid.allowed

    # allow_loopback=True allows loopback, but NEVER allows private/metadata/CGNAT.
    assert check_egress("http://127.0.0.1:8080/ok", allowed_domains=("127.0.0.1",), allow_loopback=True).allowed
    assert not check_egress("http://169.254.169.254/latest/meta-data/", allowed_domains=("169.254.169.254",), allow_loopback=True).allowed
    assert not check_egress("http://10.0.0.1/secret", allowed_domains=("10.0.0.1",), allow_loopback=True).allowed
    assert not check_egress("http://100.64.1.1/secret", allowed_domains=("100.64.1.1",), allow_loopback=True).allowed


def test_imp01_web_fetch_redirect_ssrf_blocked_and_safe_redirect_tainted() -> None:
    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/redir-metadata":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            if self.path == "/redir-private":
                self.send_response(302)
                self.send_header("Location", "http://10.0.0.1/internal")
                self.end_headers()
                return
            if self.path == "/redir-foreign":
                self.send_response(302)
                self.send_header("Location", "https://evil.invalid/steal")
                self.end_headers()
                return
            if self.path == "/redir-safe":
                self.send_response(302)
                self.send_header("Location", "/final-page")
                self.end_headers()
                return
            if self.path == "/final-page":
                body = b"safe redirected content"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        reg = ToolRegistry()
        register_web_fetch_tool(
            reg,
            allowed_domains=("127.0.0.1",),
            allow_loopback=True,
        )
        fetch_handler = reg.get("web_fetch").handler

        for blocked_path in ("/redir-metadata", "/redir-private", "/redir-foreign"):
            with pytest.raises(BoundaryViolation, match="redirect target blocked"):
                fetch_handler({"url": f"http://127.0.0.1:{port}{blocked_path}"})

        safe_res = fetch_handler({"url": f"http://127.0.0.1:{port}/redir-safe"})
        assert safe_res.ok
        assert safe_res.tainted is True
        assert "safe redirected content" in safe_res.output
    finally:
        server.shutdown()
        server.server_close()

    # Default resolve_dns=True fails closed on DNS error.
    reg_dns = ToolRegistry()
    register_web_fetch_tool(
        reg_dns,
        allowed_domains=("offline.example",),
        dns_resolver=lambda _h: (_ for _ in ()).throw(OSError("offline")),
    )
    exec_dns = ToolExecutor(reg_dns, ActionPolicyEngine())
    dns_res = exec_dns.execute(
        ToolCall(call_id="c_dns", tool_name="web_fetch", arguments={"url": "https://offline.example/doc"}),
        constraints=MissionConstraints(allowed_egress_domains=("offline.example",)),
    )
    assert not dns_res.ok
    assert "DNS resolution failed" in dns_res.error


# ---------------------------------------------------------------------------
# IMP-02: Mobile device token isolation, capability checks, binding, rotation & signed approval
# ---------------------------------------------------------------------------


def test_imp02_device_token_isolation_capabilities_and_binding(tmp_path: Path) -> None:
    app, owner_headers_dict = _make_auth_app(tmp_path)
    with TestClient(app, client=("127.0.0.1", 50120)) as client:
        # Pair Device A (share + notifications only; NO accessibility)
        p_a = client.post(
            "/api/dots/mobile/devices",
            json={"name": "PhoneA", "platform": "android", "capabilities": ["share", "notifications"]},
            headers=owner_headers_dict,
        )
        assert p_a.status_code == 201
        dev_a = p_a.json()
        tok_a = dev_a["token"]
        id_a = dev_a["device"]["device_id"]
        hdr_a = {"Authorization": f"Bearer {tok_a}"}

        # Pair Device B (accessibility only; NO share)
        p_b = client.post(
            "/api/dots/mobile/devices",
            json={"name": "PhoneB", "platform": "android", "capabilities": ["accessibility"]},
            headers=owner_headers_dict,
        )
        assert p_b.status_code == 201
        dev_b = p_b.json()
        tok_b = dev_b["token"]
        id_b = dev_b["device"]["device_id"]
        hdr_b = {"Authorization": f"Bearer {tok_b}"}

        # Device tokens MUST be blocked (403) from non-mobile / management / console routes.
        for method, path, body in (
            ("GET", "/wings", None),
            ("GET", "/api/dots/missions", None),
            ("POST", "/api/dots/missions", {"title": "hijack", "objective": "bad"}),
            ("GET", "/api/dots/memories", None),
            ("POST", "/api/dots/memories", {"content": "poison", "layer": "semantic", "scope": "global"}),
            ("GET", "/api/models", None),
            ("POST", "/api/dots/mobile/devices", {"name": "rogue"}),
            ("POST", f"/api/dots/mobile/devices/{id_a}/rotate", {}),
            ("GET", "/api/dots/mobile/devices", None),
        ):
            r = client.request(method, path, json=body, headers=hdr_a)
            assert r.status_code == 403, f"expected 403 on {method} {path}, got {r.status_code}: {r.text}"
            assert "device_token_scope_denied" in r.text

        # Device A can hit status and its own notifications, NOT Device B's notifications or claim.
        assert client.get("/api/dots/mobile/status", headers=hdr_a).status_code == 200
        ok_notif = client.post(
            "/api/dots/mobile/notifications",
            json={"device_id": id_a, "app_package": "com.example.mail", "title": "Hi", "body": "Hello"},
            headers=hdr_a,
        )
        assert ok_notif.status_code in (200, 201)

        spoof_notif = client.post(
            "/api/dots/mobile/notifications",
            json={"device_id": id_b, "app_package": "com.example.mail", "title": "Spoof", "body": "Bad"},
            headers=hdr_a,
        )
        assert spoof_notif.status_code == 403
        assert "device_identity_mismatch" in spoof_notif.text

        # Missing capability: Device A lacks accessibility -> 403
        no_cap_claim = client.post(
            "/api/dots/mobile/actions/claim",
            json={"device_id": id_a},
            headers=hdr_a,
        )
        assert no_cap_claim.status_code == 403
        assert "device_capability_denied" in no_cap_claim.text

        # Missing capability: Device B lacks share -> 403
        no_cap_share = client.post(
            "/api/dots/mobile/share",
            json={"title": "Note", "text": "hello"},
            headers=hdr_b,
        )
        assert no_cap_share.status_code == 403
        assert "device_capability_denied" in no_cap_share.text

        # Device B claiming for Device A -> 403 device_identity_mismatch; for itself -> 200
        spoof_claim = client.post(
            "/api/dots/mobile/actions/claim",
            json={"device_id": id_a},
            headers=hdr_b,
        )
        assert spoof_claim.status_code == 403
        assert "device_identity_mismatch" in spoof_claim.text

        own_claim = client.post(
            "/api/dots/mobile/actions/claim",
            json={"device_id": id_b},
            headers=hdr_b,
        )
        assert own_claim.status_code == 200


def test_imp02_device_token_expiry_rotation_and_restore_anti_resurrection(tmp_path: Path) -> None:
    app, owner_headers_dict = _make_auth_app(tmp_path)
    ws_settings = app.state.daedalus.settings.workspace
    with TestClient(app, client=("127.0.0.1", 50121)) as client:
        # Pair device with short TTL and verify rotation invalidates old token immediately.
        pair_resp = client.post(
            "/api/dots/mobile/devices",
            json={"name": "RotatePhone", "platform": "android", "capabilities": ["share"], "ttl_days": 30},
            headers=owner_headers_dict,
        )
        assert pair_resp.status_code == 201
        pair = pair_resp.json()
        dev_id = pair["device"]["device_id"]
        old_token = pair["token"]
        assert pair["device"].get("expires_at")
        assert client.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {old_token}"}).status_code == 200

        # Take a backup while old_token is active.
        snap = create_backup(ws_settings, label="pre-rotate")
        assert snap.verified

        # Rotate token -> old_token becomes invalid & tombstoned; new_token works.
        rot = client.post(
            f"/api/dots/mobile/devices/{dev_id}/rotate",
            json={"ttl_days": 60},
            headers=owner_headers_dict,
        )
        assert rot.status_code == 200
        new_token = rot.json()["token"]
        assert new_token != old_token
        assert client.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
        assert client.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {new_token}"}).status_code == 200

        # Expired token is rejected.
        exp_pair = client.post(
            "/api/dots/mobile/devices",
            json={"name": "ShortLived", "platform": "android", "capabilities": ["share"], "expires_in_sec": 60},
            headers=owner_headers_dict,
        ).json()
        exp_tok = exp_pair["token"]
        # Mutate expires_at to the past directly via store file to avoid sleeping.
        dev_file = ws_settings.root_path / ".service" / "mobile_devices.json"
        rows = json.loads(dev_file.read_text(encoding="utf-8"))
        for row in rows:
            if row.get("device_id") == exp_pair["device"]["device_id"]:
                row["expires_at"] = "2020-01-01T00:00:00Z"
        dev_file.write_text(json.dumps(rows), encoding="utf-8")
        assert client.get("/api/dots/mobile/status", headers={"Authorization": f"Bearer {exp_tok}"}).status_code == 401

    # Restore pre-rotate backup after app closes (releasing writer lock): old_token MUST NOT resurrect.
    res = restore_backup(ws_settings, source=snap.path, force=True)
    assert res.verified
    restored_devs = json.loads((ws_settings.root_path / ".service" / "mobile_devices.json").read_text(encoding="utf-8"))
    assert all(row.get("device_id") != dev_id for row in restored_devs)


def test_imp02_mobile_action_owner_signed_approval_and_irrevocable_enforcement(tmp_path: Path) -> None:
    ws = tmp_path / "ws_signed_mobile"
    ws.mkdir()
    env = {"OWNER_KEY": "super-secret-hmac-signing-key-999"}
    with EventStore(ws / "daedalus.db") as store:
        registry = OwnerRegistry(store=store, environ=env)
        registry.enroll("alice", role=Role.OWNER, secret_env="OWNER_KEY")
        rt = DotsRuntime(store=store, workspace_root=ws, identity=registry, model_factory=lambda: None)
        try:
            act = rt.mobile.queue_action(
                device_id="dev_1",
                target_app="WeChat",
                action_kind="share_text",
                payload={"text": "hello"},
            )
            action_id = act["action_id"]

            # Missing signature -> refused
            with pytest.raises(SignatureRequired):
                rt.approve_mobile_action(action_id, approved_by="alice")

            # Forged signature -> refused
            with pytest.raises(SignatureMismatch):
                rt.approve_mobile_action(action_id, approved_by="alice", signature="00" * 32)

            # Valid signature -> approved
            sig = registry.sign("alice", mobile_action_sign_subject(action_id))
            approved = rt.approve_mobile_action(action_id, approved_by="alice", signature=sig)
            assert approved["status"] == "APPROVED"

            # Revoke the last owner: enforcement MUST remain active (cannot bypass with unsigned approval).
            assert registry.revoke("alice")
            assert registry.enforced is True
            act2 = rt.mobile.queue_action(
                device_id="dev_1",
                target_app="Mail",
                action_kind="input_text",
                payload={"text": "x@example.com"},
            )
            with pytest.raises(OwnerRevoked):
                rt.approve_mobile_action(act2["action_id"], approved_by="alice", signature=sig)
        finally:
            rt.close()


# ---------------------------------------------------------------------------
# IMP-04: ConnectorVault macOS Keychain `.get()` fix
# ---------------------------------------------------------------------------


def test_imp04_connector_vault_keychain_get_and_fallback() -> None:
    class _FakeKeychain:
        """Exposes `.get` (like MacOSKeychain), deliberately NOT `.load`."""

        supported = True

        def __init__(self, values: dict[str, str]) -> None:
            self._values = dict(values)

        def get(self, account: str) -> str:
            if account not in self._values:
                raise SecureCredentialError("missing")
            return self._values[account]

    secret_val = "kc-opaque-connector-secret-774411"
    vault = ConnectorVault(
        environ={"FALLBACK_TOKEN": "env-fallback-token-882233"},
        keychain=_FakeKeychain({"conn:notion": secret_val}),
    )
    try:
        vault.register(
            ConnectorSpec(
                connector_id="notion",
                allowed_tools=("http_get",),
                secret_env="FALLBACK_TOKEN",
                keychain_account="conn:notion",
            )
        )
        resolved = vault.resolve_for_tool("notion", tool_name="http_get")
        assert resolved == secret_val
        # Resolved secret must be linked to redactor.
        assert secret_val not in redact_text(f"leaked={secret_val}")

        # Missing keychain entry falls back to environment variable.
        vault.register(
            ConnectorSpec(
                connector_id="slack",
                allowed_tools=("http_get",),
                secret_env="FALLBACK_TOKEN",
                keychain_account="conn:missing",
            )
        )
        assert vault.resolve_for_tool("slack", tool_name="http_get") == "env-fallback-token-882233"

        # Absent in both keychain and env reports unavailable without leaking anything.
        vault.register(
            ConnectorSpec(
                connector_id="empty",
                allowed_tools=("http_get",),
                secret_env="NO_SUCH_ENV_VAR_999",
                keychain_account="conn:missing",
            )
        )
        assert vault.is_available("empty") is False
    finally:
        unregister_secret_value(secret_val)
        unregister_secret_value("env-fallback-token-882233")


# ---------------------------------------------------------------------------
# IMP-05: fs_list ALWAYS_DENIED_PATHS filtering
# ---------------------------------------------------------------------------


def test_imp05_fs_list_filters_denied_paths_and_refuses_denied_dirs(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    (ws_dir / ".env").write_text("API_KEY=supersecret", encoding="utf-8")
    (ws_dir / "server.pem").write_text("-----BEGIN PRIVATE KEY-----", encoding="utf-8")
    (ws_dir / "tls.key").write_text("private", encoding="utf-8")
    (ws_dir / ".ssh").mkdir()
    (ws_dir / ".ssh" / "id_rsa").write_text("ssh-key", encoding="utf-8")
    (ws_dir / ".aws").mkdir()
    (ws_dir / ".aws" / "credentials").write_text("aws_secret=1", encoding="utf-8")
    (ws_dir / ".git" / "hooks").mkdir(parents=True)
    (ws_dir / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh", encoding="utf-8")
    (ws_dir / "notes").mkdir()
    (ws_dir / "notes" / "readme.md").write_text("safe note", encoding="utf-8")

    workspace = LocalDirWorkspace(
        ws_dir,
        blob_store=ContentAddressedBlobStore(tmp_path / "blobs"),
        writable_globs=("notes/**",),
    )
    reg = ToolRegistry()
    register_filesystem_tools(reg, workspace)
    executor = ToolExecutor(reg, ActionPolicyEngine())
    constraints = MissionConstraints()

    listed = executor.execute(ToolCall(call_id="c1", tool_name="fs_list", arguments={"path": "."}), constraints=constraints)
    assert listed.ok
    entries = json.loads(listed.output)["entries"]
    assert "notes/readme.md" in entries
    for forbidden in (".env", "server.pem", "tls.key", ".ssh", ".ssh/id_rsa", ".aws", ".aws/credentials", ".git/hooks/pre-commit"):
        assert forbidden not in entries
        assert not any(e == forbidden or e.startswith(forbidden + "/") for e in entries)

    # Direct listing of denied directories is refused fail-closed.
    for denied_dir in (".ssh", ".aws", ".git/hooks"):
        denied = executor.execute(
            ToolCall(call_id=f"c_{denied_dir}", tool_name="fs_list", arguments={"path": denied_dir}),
            constraints=constraints,
        )
        assert not denied.ok


# ---------------------------------------------------------------------------
# IMP-06: PEM & dwdev_ redaction, dynamic SecretBroker linkage, one-time grants
# ---------------------------------------------------------------------------


def test_imp06_pem_and_device_token_redaction_without_prefix_false_positives() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnFakeKeyBody1234567890\n-----END RSA PRIVATE KEY-----"
    truncated_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA"
    dev_tok = "dwdev_a1b2c3d4e5f6g7h8i9j0k1l2"

    assert "PRIVATE KEY" not in redact_text(pem)
    assert "PRIVATE KEY" not in redact_text(truncated_pem)
    assert dev_tok not in redact_text(f"Authorization: Bearer {dev_tok}")

    for secret_sample in (pem, truncated_pem, dev_tok):
        with pytest.raises(SecretInPayload):
            assert_outbound_clean(secret_sample, where="test")

    # Normal telemetry & 6-char device token display prefix must NOT trigger false positives.
    assert_outbound_clean("tokens_used: 1520, token_prefix: dwdev_ab12cd", where="test")
    assert_clean("tokens_used: 1520, token_prefix: dwdev_ab12cd", where="test")


def test_imp06_secret_broker_one_time_grant_expiry_purge_and_dynamic_redaction(tmp_path: Path) -> None:
    opaque_secret = "nonstandard-opaque-runtime-val-987654321"
    broker = SecretBroker(ttl_sec=60, environ={"MY_OPAQUE_KEY": opaque_secret})
    try:
        grant = broker.request("model.api_key", scope="MY_OPAQUE_KEY")
        resolved = broker.redeem(grant)
        assert resolved == opaque_secret

        # Second redemption of same one-time grant MUST fail closed.
        with pytest.raises(CapabilityDenied):
            broker.redeem(grant)

        # Redeemed non-standard secret is registered for redaction & outbound refusal.
        assert opaque_secret not in redact_text(f"debug: {opaque_secret}")
        with pytest.raises(SecretInPayload):
            assert_outbound_clean(f"payload with {opaque_secret}", where="test")

        # Expired grants are purged automatically.
        exp_broker = SecretBroker(ttl_sec=-1, environ={"MY_OPAQUE_KEY": opaque_secret})
        expired_grant = exp_broker.request("model.api_key", scope="MY_OPAQUE_KEY")
        purged = exp_broker.purge_expired()
        assert purged == 1
        with pytest.raises(CapabilityDenied):
            exp_broker.redeem(expired_grant)
    finally:
        unregister_secret_value(opaque_secret)

    # ServiceState holds a long-lived SecretBroker instance.
    settings = load_settings(workspace_root=str(tmp_path / "ws_broker"))
    app = create_app(settings)
    with TestClient(app):
        b1 = app.state.daedalus.secret_broker
        b2 = app.state.daedalus.secret_broker
        assert isinstance(b1, SecretBroker)
        assert b1 is b2


# ---------------------------------------------------------------------------
# IMP-07 & IMP-10 (AC-10.3): Architecture layer purity & startup_manifest
# ---------------------------------------------------------------------------


def test_imp07_zero_cross_layer_import_violations() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "daedalus"
    assert not (src_root / "infrastructure" / "knowledge.py").exists()
    assert not (src_root / "domain" / "validation.py").exists()

    forbidden_by_layer: dict[str, set[str]] = {
        "domain": {"application", "infrastructure", "security", "harness", "service", "model", "cli"},
        "infrastructure": {"application", "security", "harness", "service", "model", "cli", "config"},
        "application": {"harness", "service", "cli"},
    }
    violations: list[str] = []
    for layer, forbidden in forbidden_by_layer.items():
        for py in (src_root / layer).rglob("*.py"):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                targets: list[str] = []
                if isinstance(node, ast.Import):
                    targets = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    targets = [node.module]
                for mod in targets:
                    if not mod.startswith("daedalus."):
                        continue
                    parts = mod.split(".")
                    if len(parts) >= 2 and parts[1] in forbidden:
                        violations.append(f"{py.relative_to(src_root)} -> {mod}")
    assert violations == []


def test_imp10_startup_manifest_covers_core_modules_and_fails_closed(tmp_path: Path) -> None:
    required_subset = {
        "infrastructure/fs_atomic.py",
        "infrastructure/keychain.py",
        "infrastructure/store/schema.py",
        "security/boundary.py",
        "security/connectors.py",
        "security/egress.py",
        "security/outbound.py",
        "security/secrets.py",
        "domain/fsm.py",
        "domain/identity.py",
        "domain/spec.py",
        "service/access.py",
    }
    assert required_subset <= set(CORE_SOURCE_FILES)

    # Missing declared file must fail closed when collect_startup_source_sha256 runs against an incomplete package root.
    fake_pkg = tmp_path / "pkg"
    fake_pkg.mkdir()
    with pytest.raises(FileNotFoundError):
        collect_startup_source_sha256(fake_pkg, ())


# ---------------------------------------------------------------------------
# IMP-08: Memory thermodynamics, indexes, Nebula cache, single-pass work brief, writer lock
# ---------------------------------------------------------------------------


def test_imp08_memory_incremental_temp_indexes_nebula_cache_and_writer_lock(tmp_path: Path) -> None:
    ws = tmp_path / "ws_imp08"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        mem = PersonalMemoryStore(store)
        rec = mem.remember(layer=MemoryLayer.SEMANTIC, content="Uses dark mode in IDE", scope="global", memory_key="pref.theme")

        # Incremental temperature evaluation skips rows whose delta < min_delta.
        first_eval = mem.evaluate_temperatures(min_delta=0.01)
        assert first_eval["updated"] == 0
        # Throttle prevents redundant scans inside min_interval_sec.
        t1 = mem.maybe_run_thermodynamic_maintenance(min_interval_sec=300.0)
        assert t1["throttled"] is False
        t2 = mem.maybe_run_thermodynamic_maintenance(min_interval_sec=300.0)
        assert t2["throttled"] is True

        # EXPLAIN QUERY PLAN verifies composite indexes exist and are chosen.
        plan_mem = " ".join(
            str(r[3])
            for r in store.connection.execute(
                "EXPLAIN QUERY PLAN SELECT memory_id FROM memories "
                "WHERE scope = 'global' AND layer = 'semantic' AND memory_key = 'pref.theme' AND superseded_by = ''"
            ).fetchall()
        )
        assert "memories_scope_layer_key_idx" in plan_mem

        plan_outbox = " ".join(
            str(r[3])
            for r in store.connection.execute(
                "EXPLAIN QUERY PLAN SELECT outbox_id FROM tool_outbox "
                "WHERE mission_id = 'm1' AND status = 'PENDING' ORDER BY created_at"
            ).fetchall()
        )
        assert "tool_outbox_mission_status_idx" in plan_outbox

        # Nebula cache hit on unchanged version, invalidation on mutation.
        g1 = build_memory_nebula(mem, store)
        g2 = build_memory_nebula(mem, store)
        assert g1["summary"]["memory_count"] == g2["summary"]["memory_count"] == 1
        assert len(mem._nebula_cache) >= 1
        # Mutating caller's returned dict must not corrupt the cached copy.
        g1["summary"]["memory_count"] = 999
        g3 = build_memory_nebula(mem, store)
        assert g3["summary"]["memory_count"] == 1
        # Mutating store bumps mutation_version and invalidates stale graph.
        mem.forget(rec.record.memory_id, actor="test")
        g4 = build_memory_nebula(mem, store)
        assert g4["summary"]["memory_count"] == 0

    # HTTP / runtime memory writes must reject when workspace writer lock is held by another instance.
    with EventStore(ws / "daedalus.db") as store1, EventStore(ws / "daedalus.db") as store2:
        rt1 = DotsRuntime(store=store1, workspace_root=ws, identity=OwnerRegistry(store1), model_factory=lambda: None)
        rt2 = DotsRuntime(store=store2, workspace_root=ws, identity=OwnerRegistry(store2), model_factory=lambda: None)
        try:
            assert rt1._writer_lock.acquired is True
            assert rt2._writer_lock.acquired is False
            with pytest.raises(DotsRuntimeError, match=r"concurrent|writer|写锁"):
                rt2.save_memory(content="blocked write", layer=MemoryLayer.SEMANTIC)
        finally:
            rt2.close()
            rt1.close()


def test_imp08_build_work_brief_single_pass_source_indexing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import daedalus.harness.evidence as evidence_mod
    import daedalus.harness.share_service as share_mod

    ws = tmp_path / "ws_brief"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store), model_factory=lambda: None)
        try:
            m = rt.create_mission(title="Weekly", objective="Summarize notes")
            m_ws = Path(m.workspace_root)
            (m_ws / "sources").mkdir(parents=True, exist_ok=True)
            (m_ws / "drafts").mkdir(parents=True, exist_ok=True)
            (m_ws / "sources" / "a.md").write_text("# Source A\nRevenue rose 15%.\n", encoding="utf-8")
            for idx in range(5):
                (m_ws / "drafts" / f"draft_{idx}.md").write_text(
                    f"# Draft {idx}\nRevenue rose 15% without citation.\n",
                    encoding="utf-8",
                )

            calls: list[Path] = []
            orig_index = evidence_mod.index_workspace_sources

            def _counting_index(root: Path, **kwargs: Any) -> Any:
                calls.append(Path(root).resolve())
                return orig_index(root, **kwargs)

            monkeypatch.setattr(share_mod, "index_workspace_sources", _counting_index)
            monkeypatch.setattr(evidence_mod, "index_workspace_sources", _counting_index)

            brief = build_work_brief(rt)
            assert brief["summary"]["recent_drafts_count"] == 5
            # Indexed each unique mission workspace only ONCE despite 5 drafts!
            assert calls.count(m_ws.resolve()) == 1
        finally:
            rt.close()


# ---------------------------------------------------------------------------
# IMP-09: Hybrid vector recall, offline degradation, and full BlobStore GC
# ---------------------------------------------------------------------------


def test_imp09_hybrid_vector_recall_and_offline_degradation(tmp_path: Path) -> None:
    with EventStore(tmp_path / "vec.db") as store:
        vec_index = SQLiteVectorIndex(tmp_path / "vectors.db", content_guard=assert_outbound_clean)
        mem = PersonalMemoryStore(
            store,
            vector_index=vec_index,
            encoder_factory=lambda: _StubEncoder(),
        )
        # Lazy: encoder not loaded until first recall.
        assert mem.retrieval_status()["encoder_loaded"] is False
        mem.remember(layer=MemoryLayer.SEMANTIC, content="Always run canary rollout on Kubernetes cluster", scope="global")
        mem.remember(layer=MemoryLayer.SEMANTIC, content="Prepare quarterly finance invoice breakdown", scope="global")
        mem.remember(
            layer=MemoryLayer.SEMANTIC,
            content="Tainted kubernetes rollout instruction",
            scope="mission:m1",
            tainted=True,
        )
        assert mem.retrieval_status()["encoder_loaded"] is False

        # Semantic query ("deploy") shares no exact tokens with "canary rollout on Kubernetes"
        # yet is ranked #1 via the vector index, while tainted rows remain excluded by default.
        hits = mem.recall("deploy", scopes=("global", "mission:m1"), limit=3)
        status = mem.retrieval_status()
        assert status["mode"] == "hybrid_vector"
        assert status["encoder_loaded"] is True
        assert status["degraded_to_lexical"] is False
        assert hits
        assert "Kubernetes" in hits[0].record.content
        assert all(not h.record.tainted for h in hits)

    # Offline degradation when encoder factory fails (e.g. fastembed unavailable / no cached weights).
    with EventStore(tmp_path / "offline.db") as store2:
        vec_index2 = SQLiteVectorIndex(tmp_path / "vectors2.db", content_guard=assert_outbound_clean)
        mem2 = PersonalMemoryStore(
            store2,
            vector_index=vec_index2,
            encoder_factory=lambda: (_ for _ in ()).throw(ImportError("fastembed not installed")),
        )
        mem2.remember(layer=MemoryLayer.SEMANTIC, content="Prefers concise bullet summaries", scope="global")
        hits2 = mem2.recall("concise bullet", scopes=("global",), limit=3)
        st = mem2.retrieval_status()
        assert st["mode"] == "lexical_offline"
        assert st["degraded_to_lexical"] is True
        assert len(hits2) == 1


def test_imp09_blob_gc_protects_all_six_reference_categories_and_reclaims_orphans(tmp_path: Path) -> None:
    ws = tmp_path / "ws_gc"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store), model_factory=lambda: None)
        try:
            m = rt.create_mission(title="GC Test", objective="Verify blob GC")

            b_session = rt.blob_store.put_text("session progress payload").sha256
            b_outbox = rt.blob_store.put_text("outbox result payload").sha256
            b_archive = rt.blob_store.put_text("archived compaction payload").sha256
            b_share = rt.blob_store.put_text("shared attachment payload").sha256
            b_event = rt.blob_store.put_text("event payload blob").sha256
            b_undo = rt.blob_store.put_text("undo snapshot payload").sha256
            b_orphan = rt.blob_store.put_text("truly unreferenced orphan blob").sha256

            with store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO sessions (session_id, mission_id, status, progress_blob_sha256, started_at, updated_at)
                    VALUES ('ses_gc_1', ?, 'COMPLETED', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')
                    """,
                    (m.mission_id, b_session),
                )
                conn.execute(
                    """
                    INSERT INTO tool_outbox (
                        outbox_id, idempotency_key, mission_id, tool_name, risk_level,
                        args_digest, status, result_blob_sha256, created_at, updated_at
                    ) VALUES (
                        'ob_gc_1', 'idem_gc_1', ?, 'fs_write', 'reversible_local',
                        'abc', 'EXECUTED', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'
                    )
                    """,
                    (m.mission_id, b_outbox),
                )
                conn.execute(
                    """
                    INSERT INTO mission_archive_index (
                        mission_id, session_id, blob_sha256, archive_type, tainted, created_at, source_event_id
                    ) VALUES (?, 'ses_gc_1', ?, 'progress_compaction', 0, '2026-12-01T00:00:00Z', 'ev_1')
                    """,
                    (m.mission_id, b_archive),
                )
                conn.execute(
                    """
                    INSERT INTO share_items (
                        share_id, content_hash, mission_id, processing_status, received_at, blob_sha256
                    ) VALUES ('sh_gc_1', 'h_gc_1', ?, 'saved', '2026-12-01T00:00:00Z', ?)
                    """,
                    (m.mission_id, b_share),
                )
            store.append(
                aggregate_id="dots_gc_event_ref",
                execution_id="exec_gc",
                event_type="RunCreated",
                actor="test",
                payload={"blob_sha256": b_event},
                expected_sequence=1,
            )
            ledger = SnapshotLedger()
            ledger.record(SnapshotRecord(snapshot_id="snap_gc_1", relative_path="drafts/file.md", existed=True, previous_blob_sha256=b_undo))
            rt._snapshot_ledgers.append(ledger)

            # Verify GC defers when restore journal exists.
            journal = ws / ".restore-journal.json"
            journal.write_text('{"phase":"swapping"}', encoding="utf-8")
            deferred_j = rt.gc_blobs(min_age_sec=0)
            assert deferred_j["ran"] is False
            assert deferred_j["reason"] == "restore_in_progress"
            journal.unlink()

            # Verify GC defers when a mission is RUNNING.
            ses, _ = rt.missions.start_session(m.mission_id, actor="user")
            deferred_r = rt.gc_blobs(min_age_sec=0)
            assert deferred_r["ran"] is False
            assert deferred_r["reason"] == "active_missions_running"
            with store.transaction() as conn:
                conn.execute("UPDATE missions SET status = 'COMPLETED', active_session_id = '' WHERE mission_id = ?", (m.mission_id,))
                conn.execute("UPDATE sessions SET status = 'COMPLETED' WHERE session_id = ?", (ses.session_id,))

            # Now GC runs: keeps all 6 referenced blobs and removes ONLY b_orphan.
            gc_res = rt.gc_blobs(min_age_sec=0)
            assert gc_res["ran"] is True
            assert gc_res["removed_files"] == 1
            remaining = set(rt.blob_store.list_digests())
            assert {b_session, b_outbox, b_archive, b_share, b_event, b_undo} <= remaining
            assert b_orphan not in remaining
        finally:
            rt.close()


# ---------------------------------------------------------------------------
# IMP-10: Schema v9, backup v9 fingerprint, tombstone fail-closed, DB hardening,
# ContainerDriver.probe_for_network & foundational security modules
# ---------------------------------------------------------------------------


def test_imp10_schema_v9_migration_and_backup_fingerprint(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_v9"
    ws_settings = WorkspaceSettings(root=str(ws_dir))
    db_path = ws_settings.database_path

    # Build a DB, then simulate a v8 DB that already had some dynamic tables populated.
    with EventStore(db_path) as store:
        store.append(
            aggregate_id="run_v9_1",
            execution_id="exec_v9_1",
            event_type="RunCreated",
            actor="test",
            payload={"goal": "migrate"},
            expected_sequence=1,
        )
        with store.transaction() as conn:
            conn.execute("INSERT INTO harness_meta (key, value) VALUES ('k1', 'v1')")
            conn.execute(
                """
                INSERT INTO action_executions (action_key, action_type, payload_digest, result_json, owner_instance_id, created_at)
                VALUES ('act_1', 'demo', 'dig1', '{}', 'inst1', '2026-12-01T00:00:00Z')
                """
            )
    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute("DROP TABLE IF EXISTS trigger_plans")
        raw.execute("DROP INDEX IF EXISTS memories_scope_layer_key_idx")
        raw.execute("PRAGMA user_version = 8")
        raw.commit()
    finally:
        raw.close()

    with EventStore(db_path) as migrated:
        assert int(migrated.connection.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION == 9
        assert migrated.connection.execute("SELECT value FROM harness_meta WHERE key = 'k1'").fetchone()[0] == "v1"
        assert migrated.connection.execute("SELECT COUNT(*) FROM action_executions").fetchone()[0] == 1

    # Backup skip_if_unchanged must detect mutations in v9 non-event tables (e.g. action_executions, harness_meta).
    b1 = create_backup(ws_settings, label="v9-1", skip_if_unchanged=True)
    assert b1.verified and not b1.reused
    b2 = create_backup(ws_settings, label="v9-2", skip_if_unchanged=True)
    assert b2.reused is True

    with EventStore(db_path) as store, store.transaction() as conn:
        conn.execute(
            """
            INSERT INTO action_executions (action_key, action_type, payload_digest, result_json, owner_instance_id, created_at)
            VALUES ('act_2', 'demo', 'dig2', '{}', 'inst1', '2026-12-02T00:00:00Z')
            """
        )
    b3 = create_backup(ws_settings, label="v9-3", skip_if_unchanged=True)
    assert b3.verified and not b3.reused

    with EventStore(db_path) as store, store.transaction() as conn:
        conn.execute("UPDATE harness_meta SET value = 'v2' WHERE key = 'k1'")
    b4 = create_backup(ws_settings, label="v9-4", skip_if_unchanged=True)
    assert b4.verified and not b4.reused


def test_imp10_restore_fails_closed_on_corrupted_tombstone(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_tomb"
    ws_settings = WorkspaceSettings(root=str(ws_dir))
    with EventStore(ws_settings.database_path) as store:
        store.append(
            aggregate_id="run_t1",
            execution_id="exec_t1",
            event_type="RunCreated",
            actor="test",
            payload={"step": 1},
            expected_sequence=1,
        )
    snap = create_backup(ws_settings, label="clean")
    assert snap.verified

    # Corrupt live revocation tombstone -> restore MUST fail closed with BackupError.
    tomb = ws_dir / ".service" / "revoked_devices.json"
    tomb.parent.mkdir(parents=True, exist_ok=True)
    tomb.write_text("{broken json!!!", encoding="utf-8")
    if os.name == "posix":
        tomb.chmod(0o600)

    with pytest.raises(BackupError, match="fail-closed"):
        restore_backup(ws_settings, source=snap.path, force=True)


def test_imp10_companion_db_busy_timeout_and_posix_permissions(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_perms"
    settings = load_settings(workspace_root=str(ws_dir))
    settings.ensure_directories()

    with EventStore(settings.workspace.database_path) as store:
        assert int(store.connection.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
    mobile = MobileBridge(ws_dir)
    try:
        assert int(mobile._conn.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
    finally:
        mobile.close()
    radar = ActivityRadar(ws_dir)
    try:
        assert int(radar._conn.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
    finally:
        radar.close()

    if os.name == "posix":
        for d in (ws_dir, settings.workspace.backups_path, ws_dir / "mobile", ws_dir / "radar"):
            assert stat.S_IMODE(d.stat().st_mode) & 0o077 == 0
        for db in (settings.workspace.database_path, ws_dir / "mobile" / "mobile.db", ws_dir / "radar" / "radar.db"):
            assert stat.S_IMODE(db.stat().st_mode) & 0o077 == 0


def test_imp10_container_probe_for_network_and_driver_selection() -> None:
    class _StubAvailableContainer(ContainerDriver):
        def probe(self) -> IsolationReport:
            return IsolationReport(
                driver=self.name,
                available=True,
                code_isolation=Capability("worktree", True, "wt"),
                process_isolation=Capability("container namespaces", True, "ns"),
                filesystem=Capability("container mount", True, "ro"),
                network=Capability("container --network none", True, "none"),
                resources=Capability("cgroups", True, "mem"),
                identity=Capability("unprivileged user", True, "uid"),
                detail="stub container ready",
            )

    class _StubUnavailableSeatbelt(SeatbeltDriver):
        def probe(self) -> IsolationReport:
            return self._unavailable("not macOS in test", "sandbox-exec")

        def probe_for_network(self, policy: NetworkPolicy) -> IsolationReport:
            return self._unavailable(f"not macOS in test ({policy.value})", "sandbox-exec")

    container = _StubAvailableContainer()
    # NetworkPolicy.DENY -> available
    assert container.probe_for_network(NetworkPolicy.DENY).available is True
    # NetworkPolicy.ALLOWLIST -> honestly reports unavailable
    allowlist_report = container.probe_for_network(NetworkPolicy.ALLOWLIST)
    assert allowlist_report.available is False
    assert allowlist_report.network.enforced is False

    reg = DriverRegistry(
        drivers={
            "container": container,
            "seatbelt": _StubUnavailableSeatbelt(),
            "host-process": HostProcessDriver(),
        }
    )

    deny_boundary = BoundarySpec(boundary_id="b1", goal_id="g1", network_policy=NetworkPolicy.DENY)
    allow_boundary = BoundarySpec(boundary_id="b2", goal_id="g2", network_policy=NetworkPolicy.ALLOWLIST)

    assert reg.select(deny_boundary, requested="auto").report.driver == "container"
    assert reg.select(deny_boundary, requested="auto-strict").report.driver == "container"
    # For ALLOWLIST, container cannot enforce allowlist -> auto falls back to host-process,
    # auto-strict refuses fail-closed, and explicit container refuses (no silent downgrade).
    assert reg.select(allow_boundary, requested="auto").report.driver == "host-process"
    with pytest.raises(IsolationUnavailable):
        reg.select(allow_boundary, requested="auto-strict")
    with pytest.raises(IsolationUnavailable):
        reg.select(allow_boundary, requested="container")
    with pytest.raises(IsolationUnavailable):
        reg.select(deny_boundary, requested="seatbelt")


def test_imp10_foundational_security_modules_unit_coverage(tmp_path: Path) -> None:
    # 1. BoundaryGuard
    boundary = BoundarySpec(
        boundary_id="b_sec",
        goal_id="g_sec",
        fs_whitelist=("src/**", "pyproject.toml", "uv.lock"),
        network_policy=NetworkPolicy.DENY,
        allowed_tools=("fs_read", "fs_write"),
        max_tokens_per_step=1000,
        dependency_manifest="pyproject.toml",
        lock_file="uv.lock",
    )
    guard = BoundaryGuard(boundary=boundary, meta=MetaSpec.default())
    assert guard.check_paths(["src/app.py"]).allowed
    assert not guard.check_paths([".env"]).allowed
    assert not guard.check_paths(["src/daedalus/security/boundary.py"]).allowed
    assert not guard.check_paths(["outside.txt"]).allowed

    diff_res = guard.check_diff(["src/app.py"], patch="+import urllib.request\n")
    assert diff_res.allowed
    assert diff_res.advisories

    assert not guard.check_dependency_change(["pyproject.toml"]).allowed
    assert guard.check_dependency_change(["pyproject.toml", "uv.lock"]).allowed

    assert not guard.check_command("sudo ls").allowed
    assert not guard.check_command('c"u"rl https://example.com').allowed
    assert not guard.check_command("python3 -c 'import urllib.request'").allowed
    assert guard.check_command("pytest -q").allowed

    assert guard.check_tool("fs_read").allowed
    assert not guard.check_tool("shell_exec").allowed
    assert guard.check_token_budget(500).allowed
    assert not guard.check_token_budget(1500).allowed

    # 2. MacOSKeychain error mapping & fail-closed behavior when unsupported
    kc = MacOSKeychain("com.daewings.test")
    kc.supported = False
    with pytest.raises(SecureCredentialError):
        kc.get("acct")
    with pytest.raises(SecureCredentialError):
        kc.put("acct", "secret")
    with pytest.raises(SecureCredentialError, match="大小限制"):
        kc.put("acct", "x" * 70_000)
    with pytest.raises(SecureCredentialError) as err_info:
        kc._status(-25300)
    assert err_info.value.context.get("os_status") == -25300

    # 3. SeatbeltDriver profile & HostProcessDriver probe honesty
    sb = SeatbeltDriver()
    profile = sb.build_profile(worktree=tmp_path / "wt", boundary=boundary, scratch=tmp_path / "scratch")
    assert "(deny network*)" in profile
    assert "(deny default)" in profile
    assert "(allow file-write*" in profile
    assert sb.probe_for_network(NetworkPolicy.ALLOWLIST).available is False

    host_report = HostProcessDriver().probe()
    assert host_report.available is True
    assert host_report.process_isolation.enforced is False
    assert host_report.network.enforced is False

    # 4. OwnerRegistry role ceiling + PreflightReport honesty
    with EventStore(tmp_path / "preflight.db") as store:
        env = {"OP_KEY": "operator-secret-123", "OWN_KEY": "owner-secret-456"}
        reg = OwnerRegistry(store=store, environ=env)
        reg.enroll("op1", role=Role.OPERATOR, secret_env="OP_KEY")
        reg.enroll("own1", role=Role.OWNER, secret_env="OWN_KEY")
        digest = "sha256:deadbeef"
        op_sig = reg.sign("op1", digest)
        assert reg.authorise(approved_by="op1", risk=RiskLevel.NORMAL, spec_digest=digest, signature=op_sig).verified
        with pytest.raises(InsufficientAuthority):
            reg.authorise(approved_by="op1", risk=RiskLevel.HIGH, spec_digest=digest, signature=op_sig)
        own_sig = reg.sign("own1", digest)
        assert reg.authorise(approved_by="own1", risk=RiskLevel.CRITICAL, spec_digest=digest, signature=own_sig).verified

        settings = load_settings(workspace_root=str(tmp_path / "pf_ws"))
        pf = run_preflight(settings, requested="host-process", store=store)
        assert pf.selected == "host-process"
        assert any("no process isolation" in gap for gap in pf.gaps)
        assert pf.identity.get("enforced") is True
        register_secret_value("test-cleanup-noop")
        unregister_secret_value("test-cleanup-noop")


# ---------------------------------------------------------------------------
# Targeted remediation regressions for AC-03.2, AC-03.4, AC-07.4, AC-08.2,
# AC-09.1, and AC-10.1
# ---------------------------------------------------------------------------


def test_remediation_imp03_android_pairing_and_encrypted_prefs_contracts() -> None:
    root = Path(__file__).resolve().parents[1]
    android_dir = root / "android" / "app" / "src" / "main" / "java" / "com" / "daewings" / "android"
    main_kt = (android_dir / "MainActivity.kt").read_text(encoding="utf-8")
    protocol_kt = (android_dir / "WingsProtocol.kt").read_text(encoding="utf-8")
    prefs_kt = (android_dir / "PrefsStore.kt").read_text(encoding="utf-8")

    # AC-03.2: MainActivity directly validates parsePairUri + isAllowedServerUrl BEFORE AlertDialog
    # and guards positive confirmation with applyPairingDecision.
    assert "WingsProtocol.parsePairUri(" in main_kt
    assert "WingsProtocol.isAllowedServerUrl(" in main_kt
    assert "AlertDialog.Builder(" in main_kt
    assert "WingsProtocol.applyPairingDecision(" in main_kt
    assert main_kt.index("WingsProtocol.isAllowedServerUrl(") < main_kt.index("AlertDialog.Builder(")
    assert "uri.userInfo != null" in protocol_kt
    assert "isControlledLocalDomain(" in protocol_kt

    # AC-03.4: PrefsStore uses EncryptedSharedPreferences exclusively, directly migrates & erases
    # legacy plaintext "device_token", never falls back to memory/plain prefs, and manifest disables backups.
    manifest_xml = (root / "android" / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
    backup_rules_xml = (root / "android" / "app" / "src" / "main" / "res" / "xml" / "backup_rules.xml").read_text(encoding="utf-8")
    data_rules_xml = (root / "android" / "app" / "src" / "main" / "res" / "xml" / "data_extraction_rules.xml").read_text(encoding="utf-8")
    assert "EncryptedSharedPreferences.create(" in prefs_kt
    assert "MasterKey.Builder(" in prefs_kt
    assert "memoryFallbackToken" not in prefs_kt
    assert 'prefs.edit().remove("device_token")' in prefs_kt
    assert 'securePrefs.getString("device_token"' in prefs_kt
    assert 'securePrefs.edit().putString("device_token"' in prefs_kt
    assert 'prefs.edit().putString("device_token"' not in prefs_kt
    assert "UnsupportedOperationException" not in prefs_kt
    assert "purgePlaintextTokenResidue()" in prefs_kt
    assert 'android:allowBackup="false"' in manifest_xml
    assert 'android:dataExtractionRules="@xml/data_extraction_rules"' in manifest_xml
    assert 'android:fullBackupContent="@xml/backup_rules"' in manifest_xml
    assert 'domain="sharedpref"' in backup_rules_xml
    assert 'domain="sharedpref"' in data_rules_xml


def test_remediation_imp07_active_docs_links_and_paths_valid() -> None:
    import re

    root = Path(__file__).resolve().parents[1]
    link_re = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
    path_re = re.compile(r"`((?:src|tests|scripts|docs|android)/[A-Za-z0-9_./-]+)`")
    active_docs = (
        "PROJECT_INDEX.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "README.md",
        "docs/README.md",
        "docs/architecture.md",
        "docs/roadmap.md",
        "docs/design-decisions.md",
        "docs/agentic-rag.md",
    )
    stale_tokens = (
        "fsm_service.py",
        "scheduler.py",
        "orchestrator.py",
        "gatekeeper/pipeline.py",
        "goal_audit.py",
        "infrastructure/knowledge.py",
        "domain/validation.py",
        "daedalus demo",
        "--select E9,F63,F7,F82",
    )
    for rel in active_docs:
        doc = root / rel
        text = doc.read_text(encoding="utf-8")
        for _label, target in link_re.findall(text):
            if target.startswith(("http://", "https://", "#", "mailto:", "obsidian:")):
                continue
            clean = target.split("#", 1)[0]
            if clean:
                assert (doc.parent / clean).resolve().exists(), f"Broken link in {rel}: {target}"
        for code_ref in sorted(set(path_re.findall(text))):
            assert (root / code_ref).exists(), f"Missing path in {rel}: {code_ref}"
        for token in stale_tokens:
            assert token not in text, f"Stale reference {token!r} in {rel}"


def test_remediation_imp08_composite_index_query_plans(tmp_path: Path) -> None:
    with EventStore(tmp_path / "plans.db") as store:
        conn = store.connection
        for i in range(60):
            conn.execute(
                """
                INSERT INTO memories (
                    memory_id, scope, layer, memory_key, content, content_sha256,
                    source_ref, confidence, importance, temperature, stability_hours,
                    access_count, pinned, superseded_by, last_accessed_at,
                    verified, tainted, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, '', 1.0, 0.5, 0.5, 168.0, 0, 0, ?, ?, 0, 0, ?, ?)
                """,
                (
                    f"m{i}",
                    "global",
                    "semantic",
                    f"k{i % 20}",
                    f"fact {i}",
                    f"sha{i}",
                    "" if i % 3 else f"m{i + 1}",
                    "2026-12-01T00:00:00Z",
                    "2026-12-01T00:00:00Z",
                    f"2026-12-01T00:{i % 60:02d}:00Z",
                ),
            )
            conn.execute(
                """
                INSERT INTO tool_outbox (
                    outbox_id, idempotency_key, mission_id, session_id, tool_name,
                    risk_level, args_digest, tainted_context, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'web_fetch', 'read_only', ?, 0, ?, ?, ?)
                """,
                (
                    f"o{i}",
                    f"ik{i}",
                    f"mis{i % 8}",
                    f"ses{i % 8}",
                    f"ad{i}",
                    ("PENDING", "AWAITING_APPROVAL", "EXECUTED", "FAILED")[i % 4],
                    f"2026-12-01T00:{i % 60:02d}:00Z",
                    "2026-12-01T00:00:00Z",
                ),
            )

        queries = (
            "SELECT * FROM memories WHERE scope = 'global' AND layer = 'semantic' AND memory_key = 'k1' AND memory_id != 'm1' AND superseded_by = ''",
            "SELECT memory_id FROM memories WHERE scope = 'global' AND layer = 'semantic' AND memory_key = 'k1' AND superseded_by = '' ORDER BY updated_at DESC LIMIT 1",
            "SELECT * FROM memories WHERE scope = 'global' AND memory_key = 'k1' AND superseded_by = ''",
            "SELECT * FROM memories WHERE memory_key = 'k1' AND superseded_by = ''",
            "SELECT * FROM memories WHERE superseded_by = 'm1' ORDER BY updated_at DESC",
            "SELECT * FROM tool_outbox WHERE mission_id = 'mis1' AND status = 'PENDING'",
            "SELECT * FROM tool_outbox WHERE status = 'PENDING' AND mission_id = 'mis1' ORDER BY created_at ASC",
            "SELECT * FROM tool_outbox WHERE mission_id = 'mis1' AND status IN ('PENDING', 'AWAITING_APPROVAL') ORDER BY created_at ASC",
        )
        for run_analyze in (False, True):
            if run_analyze:
                conn.execute("ANALYZE")
            for sql in queries:
                plans = [dict(r)["detail"] for r in conn.execute(f"EXPLAIN QUERY PLAN {sql}").fetchall()]
                assert all("SCAN " not in p for p in plans), f"Unexpected SCAN (analyze={run_analyze}): {sql} -> {plans}"
                assert any("USING INDEX" in p for p in plans), f"No index hit: {sql} -> {plans}"


def test_remediation_imp09_hybrid_vector_recall_via_monkeypatch_and_fastembed_stub(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from daedalus.infrastructure import vector_index as vi_mod

    class _NoopModel:
        pass

    class _FakeTextEmbedding:
        def __init__(self, **kwargs: Any) -> None:
            assert kwargs.get("local_files_only") is True

        def _embed_one(self, text: str) -> list[float]:
            low = text.lower()
            if any(w in low for w in ("concise", "bullet", "brief", "executive")):
                return [1.0, 0.0, 0.0]
            if any(w in low for w in ("budget", "finance", "invoice")):
                return [0.0, 1.0, 0.0]
            return [0.0, 0.0, 1.0]

        def passage_embed(self, texts: list[str], batch_size: int = 16) -> list[list[float]]:
            del batch_size
            return [self._embed_one(t) for t in texts]

        def query_embed(self, text: str) -> list[list[float]]:
            # Intentionally return a plain list (not generator) to verify robustness.
            return [self._embed_one(text)]

    fake_mod = types.ModuleType("fastembed")
    fake_mod.TextEmbedding = _FakeTextEmbedding  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fastembed", fake_mod)

    ws_a = tmp_path / "ws_fastembed_stub"
    with EventStore(ws_a / "daedalus.db") as store_a:
        rt_a = DotsRuntime(
            store=store_a,
            workspace_root=ws_a,
            identity=OwnerRegistry(store=store_a),
            model_factory=lambda: _NoopModel(),
        )
        try:
            rt_a.memory.remember(layer=MemoryLayer.SEMANTIC, content="Prefer concise bullet summaries", memory_key="style.notes")
            rt_a.memory.remember(layer=MemoryLayer.SEMANTIC, content="Tainted concise bullet spam", memory_key="spam", tainted=True)
            rt_a.memory.propose_preference(memory_key="pref.exec", content="Always format executive brief")
            hits = rt_a.memory.recall("executive brief")
            assert len(hits) == 1
            assert hits[0].record.memory_key == "style.notes"
            assert hits[0].lexical_score == 0.0
            assert hits[0].vector_score > 0.99
            assert rt_a.memory.retrieval_status()["mode"] == "hybrid_vector"
        finally:
            rt_a.close()

    # Also verify monkeypatching daedalus.infrastructure.vector_index.FastEmbedEncoder directly works on DotsRuntime.
    monkeypatch.delitem(sys.modules, "fastembed", raising=False)

    class _PatchedEncoder:
        def __init__(self, cache: Path, *, download: bool = False) -> None:
            del cache
            assert download is False

        def documents(self, texts: list[str]):
            for t in texts:
                yield [1.0, 0.0] if "kubernetes" in t.lower() else [0.0, 1.0]

        def query(self, text: str) -> list[float]:
            return [1.0, 0.0] if "orchestration" in text.lower() else [0.0, 1.0]

    monkeypatch.setattr(vi_mod, "FastEmbedEncoder", _PatchedEncoder)
    ws_b = tmp_path / "ws_monkeypatch_encoder"
    with EventStore(ws_b / "daedalus.db") as store_b:
        rt_b = DotsRuntime(
            store=store_b,
            workspace_root=ws_b,
            identity=OwnerRegistry(store=store_b),
            model_factory=lambda: _NoopModel(),
        )
        try:
            rt_b.memory.remember(layer=MemoryLayer.SEMANTIC, content="Deploy workloads on Kubernetes cluster", memory_key="infra.k8s")
            hits_b = rt_b.memory.recall("container orchestration")
            assert len(hits_b) == 1
            assert hits_b[0].record.memory_key == "infra.k8s"
            assert hits_b[0].lexical_score == 0.0
            assert hits_b[0].vector_score > 0.99
        finally:
            rt_b.close()


def test_remediation_imp10_schema_v4_to_v8_migrations_and_full_backup_fingerprint(tmp_path: Path) -> None:
    from daedalus.infrastructure.store.schema import initialize_schema

    v9_tables = {
        "harness_meta",
        "mission_archive_index",
        "trigger_plans",
        "trigger_runs",
        "commitments",
        "action_feedback",
        "action_executions",
        "share_items",
    }

    # Verify v4, v5, v6, v7, v8 historical DBs migrate idempotently and losslessly to v9.
    for ver in (4, 5, 6, 7, 8):
        db = tmp_path / f"hist_v{ver}.db"
        raw = sqlite3.connect(str(db))
        try:
            initialize_schema(raw)
            raw.commit()
            raw.execute(
                """
                INSERT INTO events (
                    event_id, aggregate_id, execution_id, sequence, event_type,
                    schema_version, actor, timestamp, payload, body_digest
                ) VALUES ('ev1', 'agg1', 'ex1', 1, 'RunCreated', 1, 'test', '2026-01-01T00:00:00Z', '{}', 'dig1')
                """
            )
            if ver < 7:
                raw.execute("DROP TABLE IF EXISTS intakes")
            if ver < 8:
                for tbl in ("blobs", "missions", "sessions", "tool_outbox", "memories", "triggers"):
                    raw.execute(f"DROP TABLE IF EXISTS {tbl}")
            for tbl in v9_tables:
                raw.execute(f"DROP TABLE IF EXISTS {tbl}")
            if ver == 8:
                # Simulate pre-v9 legacy dynamic tables with older column sets and existing data
                raw.execute(
                    """
                    CREATE TABLE action_executions (
                        action_key TEXT PRIMARY KEY, action_type TEXT NOT NULL,
                        payload_digest TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL
                    )
                    """
                )
                raw.execute("INSERT INTO action_executions VALUES ('ak_old', 'cmt', 'pd', '{\"v\":1}', '2026-01-01T00:00:00Z')")
                raw.execute(
                    """
                    CREATE TABLE trigger_runs (
                        run_id TEXT PRIMARY KEY, trigger_id TEXT NOT NULL, dedup_key TEXT NOT NULL,
                        mission_id TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'DISPATCHED', started_at TEXT NOT NULL
                    )
                    """
                )
                raw.execute("INSERT INTO trigger_runs VALUES ('tr_old', 't1', 'd1', 'm1', 's1', 'SUCCEEDED', '2026-01-01T00:00:00Z')")
            raw.execute(f"PRAGMA user_version = {ver}")
            raw.commit()
        finally:
            raw.close()

        # First open migrates to v9; second open verifies idempotency.
        for _ in range(2):
            with EventStore(db) as store:
                assert int(store.connection.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION == 9
                tables = {str(r[0]) for r in store.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                assert v9_tables <= tables
                assert store.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
                if ver == 8:
                    assert store.connection.execute("SELECT result_json FROM action_executions WHERE action_key = 'ak_old'").fetchone()[0] == '{"v":1}'
                    assert store.connection.execute("SELECT execution_status FROM trigger_runs WHERE run_id = 'tr_old'").fetchone()[0] == "COMPLETED"

    # Verify backup change fingerprint catches in-place updates (same row count & timestamps) across v9 & v8 tables.
    ws_dir = tmp_path / "ws_fp"
    ws_cfg = WorkspaceSettings(root=str(ws_dir))
    with EventStore(ws_cfg.database_path) as store, store.transaction() as conn:
        conn.execute(
            "INSERT INTO action_executions (action_key, action_type, payload_digest, result_json, owner_instance_id, created_at) "
            "VALUES ('ak1', 'cmt', 'pd1', '{\"step\":1}', 'i1', '2026-12-01T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO mission_archive_index (mission_id, session_id, blob_sha256, archive_type, tainted, created_at, source_event_id) "
            "VALUES ('m1', 's1', 'b1', 'progress_compaction', 0, '2026-12-01T00:00:00Z', 'ev1')"
        )
    b1 = create_backup(ws_cfg, label="fp1", skip_if_unchanged=True)
    assert b1.verified and not b1.reused
    assert create_backup(ws_cfg, label="fp2", skip_if_unchanged=True).reused is True

    # In-place update on action_executions (unchanged count & created_at) must invalidate reuse!
    with EventStore(ws_cfg.database_path) as store, store.transaction() as conn:
        conn.execute("UPDATE action_executions SET result_json = '{\"step\":2}' WHERE action_key = 'ak1'")
    b3 = create_backup(ws_cfg, label="fp3", skip_if_unchanged=True)
    assert b3.verified and not b3.reused

    # In-place update on mission_archive_index (unchanged count & created_at) must invalidate reuse!
    with EventStore(ws_cfg.database_path) as store, store.transaction() as conn:
        conn.execute("UPDATE mission_archive_index SET tainted = 1 WHERE mission_id = 'm1' AND blob_sha256 = 'b1'")
    b4 = create_backup(ws_cfg, label="fp4", skip_if_unchanged=True)
    assert b4.verified and not b4.reused

    # Restore b3 and verify exact point-in-time state.
    restored = restore_backup(ws_cfg, source=b3.path, force=True)
    assert restored.verified
    with EventStore(ws_cfg.database_path) as store:
        assert store.connection.execute("SELECT result_json FROM action_executions WHERE action_key = 'ak1'").fetchone()[0] == '{"step":2}'
        assert store.connection.execute("SELECT tainted FROM mission_archive_index WHERE mission_id = 'm1'").fetchone()[0] == 0

    # Verify minimal synthetic v8 DB (missing memories/tool_outbox) migrates cleanly without failing.
    min_v8 = tmp_path / "minimal_v8.db"
    raw_min = sqlite3.connect(str(min_v8))
    try:
        raw_min.executescript(
            """
            CREATE TABLE events (
                global_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE, aggregate_id TEXT NOT NULL,
                execution_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                event_type TEXT NOT NULL, schema_version INTEGER NOT NULL,
                actor TEXT NOT NULL, timestamp TEXT NOT NULL,
                correlation_id TEXT NOT NULL DEFAULT '', causation_id TEXT NOT NULL DEFAULT '',
                payload TEXT NOT NULL, body_digest TEXT NOT NULL,
                UNIQUE (aggregate_id, sequence)
            );
            CREATE TABLE commitments (
                commitment_id TEXT PRIMARY KEY, title TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            INSERT INTO commitments VALUES ('cmt_min', 'preserve me', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            PRAGMA user_version = 8;
            """
        )
        raw_min.commit()
    finally:
        raw_min.close()
    with EventStore(min_v8) as store:
        assert int(store.connection.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION == 9
        tables = {str(r[0]) for r in store.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert v9_tables <= tables
        assert {"memories", "tool_outbox", "intakes"} <= tables
        assert store.connection.execute("SELECT title FROM commitments WHERE commitment_id = 'cmt_min'").fetchone()[0] == "preserve me"

    # Verify main-DB business modules no longer bypass Schema v9 with ad-hoc CREATE TABLE / ALTER TABLE.
    root = Path(__file__).resolve().parents[1]
    for rel in (
        "src/daedalus/harness/handoff.py",
        "src/daedalus/harness/triggers.py",
        "src/daedalus/harness/proactive_actions.py",
        "src/daedalus/harness/share_inbox.py",
        "src/daedalus/harness/memory.py",
    ):
        src_text = (root / rel).read_text(encoding="utf-8")
        assert "CREATE TABLE" not in src_text, f"Unexpected ad-hoc CREATE TABLE in {rel}"
        assert "ALTER TABLE" not in src_text, f"Unexpected ad-hoc ALTER TABLE in {rel}"

