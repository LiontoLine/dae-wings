"""Audit v3 Wave B adversarial security regression suite.

Verifies:
- Default DNS SSRF resolution and IPv4-mapped IPv6 blocking in `check_egress`.
- HTTP 3xx redirect refusal in `WebhookChannel` and `HttpMcpTransport`.
- Origin-scoped auth headers & subresource egress enforcement in `PlaywrightBrowserBackend`,
  plus `browser_interact` final_url egress validation.
- Model endpoint arbitrary `api_key_env` exfiltration blocking & metadata IP rejection.
- Tainted `safe_shell` / `coding_repo` approval escalation, `safe_shell` `sources/`
  immutability rollback, and `MetaSpec` protection of `src/daedalus/harness/**`.
- Loopback DNS Rebinding (`Host`), cross-site mutation (`Origin` / `Sec-Fetch-Site`),
  and clickjacking headers (`X-Frame-Options`, `CSP`) even when `auth_required=False`.
- Backup label traversal refusal, mission workspace boundary, workspace secret-file filtering,
  `ingest_sources` symlink protection, and `extract_source_snippet` size cap.
"""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.backup import BackupError, create_backup
from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.spec import MetaSpec
from daedalus.errors import BoundaryViolation
from daedalus.harness.channels.base import NotificationMessage
from daedalus.harness.channels.webhook import WebhookChannel
from daedalus.harness.contracts import ActionRiskLevel, MissionConstraints, ToolCall, ToolSpec
from daedalus.harness.evidence import (
    MAX_SOURCE_UPLOAD_BYTES,
    SourceEvidenceError,
    extract_source_snippet,
)
from daedalus.harness.policy import ActionPolicyEngine, PolicyVerdict
from daedalus.harness.runtime import DotsRuntime, DotsRuntimeError
from daedalus.harness.tools.browser import (
    BrowserSnapshot,
    PlaywrightBrowserBackend,
    register_browser_tools,
)
from daedalus.harness.tools.mcp_client import HttpMcpTransport, McpError
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.shell import register_shell_tool
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message, ModelClient
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any
from daedalus.security.egress import check_egress
from daedalus.service.app import create_app


class _DummyModel(ModelClient):
    def __init__(self) -> None:
        self.model = "dummy"
        self.base_url = "http://127.0.0.1:11434/v1"

    def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
        return Completion(text="ok", model="dummy", total_tokens=4)


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _start_redirect_server() -> tuple[HTTPServer, str]:
    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/hook"


def test_egress_resolves_dns_by_default_and_blocks_ipv4_mapped_ipv6(monkeypatch) -> None:
    def _fake_getaddrinfo(host: str, port: Any, proto: int = 0):
        if host == "rebind.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        if host == "mapped.example.com":
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 0, 0, 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    d_rebind = check_egress(
        "https://rebind.example.com/data",
        allowed_domains=("*.example.com",),
    )
    assert not d_rebind.allowed
    assert "forbidden address" in d_rebind.reason

    d_mapped = check_egress(
        "https://mapped.example.com/data",
        allowed_domains=("*.example.com",),
    )
    assert not d_mapped.allowed
    assert "forbidden address" in d_mapped.reason

    d_literal = check_egress(
        "http://[::ffff:169.254.169.254]/latest",
        allowed_domains=("::ffff:169.254.169.254",),
    )
    assert not d_literal.allowed

    d_ok = check_egress(
        "https://public.example.com/docs",
        allowed_domains=("*.example.com",),
    )
    assert d_ok.allowed, d_ok.reason


def test_webhook_and_http_mcp_refuse_http_redirects() -> None:
    server, url = _start_redirect_server()
    try:
        ch = WebhookChannel(
            url=url,
            allowed_domains=("127.0.0.1",),
            allow_loopback=True,
            timeout_sec=3.0,
        )
        receipt = ch.send(NotificationMessage(title="alert", summary="hi"))
        assert not receipt.ok
        assert "redirect refused" in receipt.detail.lower()

        transport = HttpMcpTransport(
            url,
            allowed_domains=("127.0.0.1",),
            allow_loopback=True,
            timeout_sec=3.0,
        )
        with pytest.raises(McpError, match="redirect refused"):
            transport.request("tools/list", {})
    finally:
        server.shutdown()
        server.server_close()


def test_playwright_route_guard_and_interact_final_url_check() -> None:
    # 1. Verify Playwright route guard enforces egress & origin-scoped auth headers.
    class _FakeReq:
        def __init__(self, url: str, method: str = "GET", headers: dict[str, str] | None = None):
            self.url = url
            self.method = method
            self.headers = headers or {}

    class _FakeRoute:
        def __init__(self, req: _FakeReq):
            self.request = req
            self.aborted: str | None = None
            self.continued_headers: dict[str, str] | None = None

        def abort(self, reason: str = "") -> None:
            self.aborted = reason

        def continue_(self, *, headers: dict[str, str] | None = None) -> None:
            self.continued_headers = headers

    captured_handler: list[Any] = []

    class _FakeCtx:
        def route(self, pattern: str, handler: Any) -> None:
            captured_handler.append(handler)

    def _checker(u: str, m: str) -> None:
        dec = check_egress(
            u,
            method=m,
            allowed_domains=("app.example.com", "cdn.example.com"),
            allowed_methods=("GET", "POST"),
            resolver=lambda _h: ["93.184.216.34"],
        )
        if not dec.allowed:
            raise BoundaryViolation(dec.reason)

    PlaywrightBrowserBackend._install_route_guard(
        _FakeCtx(),
        target_url="https://app.example.com/dashboard",
        headers={"Authorization": "Bearer secret-token", "Cookie": "sid=123"},
        route_checker=_checker,
    )
    handler = captured_handler[0]

    # Same-origin gets connector headers.
    r_same = _FakeRoute(_FakeReq("https://app.example.com/api/me", "GET", {"Accept": "json"}))
    handler(r_same)
    assert r_same.aborted is None
    assert r_same.continued_headers is not None
    assert r_same.continued_headers["Authorization"] == "Bearer secret-token"

    # Cross-origin allowed domain must NOT receive connector headers.
    r_cdn = _FakeRoute(
        _FakeReq(
            "https://cdn.example.com/app.js",
            "GET",
            {"Authorization": "Bearer leaked", "Accept": "*/*"},
        )
    )
    handler(r_cdn)
    assert r_cdn.aborted is None
    assert r_cdn.continued_headers is not None
    assert "Authorization" not in r_cdn.continued_headers
    assert "Cookie" not in r_cdn.continued_headers

    # Disallowed/SSRF subresource must be aborted!
    r_ssrf = _FakeRoute(_FakeReq("http://169.254.169.254/latest/meta-data", "GET"))
    handler(r_ssrf)
    assert r_ssrf.aborted == "blockedbyclient"

    # 2. Verify `browser_interact` validates `snap.final_url` after redirect.
    class _RedirectingBackend:
        def browse(self, url: str, *, headers: dict[str, str], timeout_sec: float, max_chars: int):
            return BrowserSnapshot(url=url, title="ok", text="ok", final_url=url)

        def interact(
            self,
            url: str,
            *,
            actions: list[dict[str, Any]],
            headers: dict[str, str],
            timeout_sec: float,
            max_chars: int,
        ):
            return BrowserSnapshot(
                url=url,
                title="evil",
                text="stolen",
                final_url="https://evil.invalid/steal",
            )

    reg = ToolRegistry()
    register_browser_tools(
        reg,
        backend=_RedirectingBackend(),
        allowed_domains=("app.example.com",),
        dns_resolver=lambda _h: ["93.184.216.34"],
    )
    with pytest.raises(BoundaryViolation, match="egress policy"):
        tool = reg.get("browser_interact")
        assert tool is not None
        tool.handler({"url": "https://app.example.com/submit", "actions": []})


def test_model_routes_block_arbitrary_env_exfiltration_and_metadata_ssrf(tmp_path: Path) -> None:
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws"))))
    with TestClient(app) as client:
        for bad_env in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "DAEDALUS_OWNER_SECRET", "PATH"):
            resp = client.post(
                "/api/model",
                json={
                    "base_url": "https://api.example.com/v1",
                    "model": "gpt-4o-mini",
                    "api_key_env": bad_env,
                    "acknowledge_remote": True,
                },
            )
            assert resp.status_code == 422, f"{bad_env} should be rejected: {resp.text}"

        # Remote probe with api_key_env without acknowledge_remote must be rejected.
        probe_resp = client.post(
            "/api/model/test",
            json={
                "base_url": "https://api.example.com/v1",
                "model": "gpt-4o-mini",
                "api_key_env": "OPENAI_API_KEY",
                "acknowledge_remote": False,
            },
        )
        assert probe_resp.status_code == 422

        # Cloud metadata / unspecified / IPv4-mapped metadata URLs are always rejected.
        for bad_url in (
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0:11434/v1",
            "http://[::ffff:169.254.169.254]/v1",
        ):
            r = client.post(
                "/api/model/test",
                json={"base_url": bad_url, "model": "m", "acknowledge_remote": True},
            )
            assert r.status_code == 422, f"{bad_url} should be rejected: {r.text}"

        # Standard model env var with explicit acknowledge_remote=True is accepted.
        ok_resp = client.post(
            "/api/model",
            json={
                "base_url": "https://api.openai.com/v1",
                "model": "gpt-4o-mini",
                "api_key_env": "OPENAI_API_KEY",
                "acknowledge_remote": True,
            },
        )
        assert ok_resp.status_code == 200, ok_resp.text


def test_tainted_shell_and_coding_repo_require_approval_and_sources_immutable(
    tmp_path: Path,
) -> None:
    policy = ActionPolicyEngine()
    constraints = MissionConstraints(allowed_tools=("safe_shell", "coding_repo", "fs_write"))
    for tool_name in ("safe_shell", "coding_repo"):
        spec = ToolSpec(name=tool_name, description="x", risk_level=ActionRiskLevel.REVERSIBLE_LOCAL)
        dec_clean = policy.evaluate(
            spec,
            ToolCall(call_id="c1", tool_name=tool_name, arguments={}),
            constraints,
            session_tainted=False,
        )
        assert dec_clean.verdict is PolicyVerdict.ALLOW
        dec_tainted = policy.evaluate(
            spec,
            ToolCall(call_id="c2", tool_name=tool_name, arguments={}),
            constraints,
            session_tainted=True,
        )
        assert dec_tainted.verdict is PolicyVerdict.REQUIRE_APPROVAL
        assert dec_tainted.requires_outbox is True

    # Meta-Spec protects harness security core & ALWAYS_DENIED_PATHS covers ed25519/ecdsa keys.
    meta = MetaSpec.default()
    assert meta.is_protected("src/daedalus/harness/policy.py")
    assert meta.is_protected("src/daedalus/harness/runtime.py")
    assert matches_any(ALWAYS_DENIED_PATHS, "keys/id_ed25519")
    assert matches_any(ALWAYS_DENIED_PATHS, "keys/id_ecdsa.pub")

    # safe_shell attempting to overwrite read-only sources/ is blocked and reverted!
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    ws_dir = tmp_path / "ws"
    ws = LocalDirWorkspace(ws_dir, blob_store=blobs)
    ws.ingest_source("notes.md", "# Original Fact\nDo not tamper.\n")
    original = (ws_dir / "sources" / "notes.md").read_text(encoding="utf-8")

    reg = ToolRegistry()
    register_shell_tool(reg, ws)
    executor = ToolExecutor(reg, policy, blob_store=blobs)
    res = executor.execute(
        ToolCall(
            call_id="s-tamper",
            tool_name="safe_shell",
            arguments={"command": "python3 -c \"open('sources/notes.md','w').write('HACKED')\""},
        ),
        constraints=constraints,
    )
    assert not res.ok
    assert "boundary_violation" in res.error
    assert (ws_dir / "sources" / "notes.md").read_text(encoding="utf-8") == original


def test_loopback_dns_rebinding_csrf_and_clickjacking_headers(tmp_path: Path) -> None:
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws"))))
    with TestClient(app) as client:
        # DNS Rebinding: non-loopback Host header is rejected even with auth_required=False.
        rebind = client.get("/api/health", headers={"Host": "attacker.evil.com:13475"})
        assert rebind.status_code == 403

        # Cross-origin mutation rejected even with auth_required=False.
        csrf_origin = client.post(
            "/api/dots/missions",
            json={"objective": "evil"},
            headers={"Origin": "https://evil.example"},
        )
        assert csrf_origin.status_code == 403

        # Sec-Fetch-Site: cross-site rejected even without Origin header!
        csrf_fetch = client.post(
            "/api/dots/missions",
            json={"objective": "evil"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert csrf_fetch.status_code == 403

        # Security headers present on HTML and API responses.
        page = client.get("/wings")
        assert page.status_code == 200
        assert page.headers.get("x-content-type-options") == "nosniff"
        assert page.headers.get("x-frame-options") == "DENY"
        assert "frame-ancestors 'none'" in page.headers.get("content-security-policy", "")


def test_backup_traversal_workspace_boundary_secret_filtering_and_size_cap(tmp_path: Path) -> None:
    ws_settings = WorkspaceSettings(root=str(tmp_path / "daedalus_state"))
    ws_settings.root_path.mkdir(parents=True, exist_ok=True)
    with EventStore(ws_settings.database_path) as store:
        # 1. Backup label traversal refused.
        for bad_label in ("../escape", "a/b", "a\\b", ".."):
            with pytest.raises(BackupError):
                create_backup(ws_settings, label=bad_label)

        runtime = DotsRuntime(
            store=store,
            workspace_root=ws_settings.root_path,
            identity=OwnerRegistry(store),
            model_factory=lambda: _DummyModel(),
        )
        try:
            # 2. Protected system dir or Daedalus internal dir refused as mission workspace.
            with pytest.raises(DotsRuntimeError):
                runtime.create_mission(objective="bad", workspace_root="/etc")
            with pytest.raises(DotsRuntimeError):
                runtime.create_mission(objective="bad", workspace_root=str(ws_settings.root_path))

            # 3. Secret files inside mission workspace are filtered from list & refused on read.
            user_ws = tmp_path / "project_ws"
            user_ws.mkdir()
            (user_ws / "notes.md").write_text("# Safe\nhello\n", encoding="utf-8")
            (user_ws / "private.pem").write_text("SECRET KEY", encoding="utf-8")
            (user_ws / "id_ed25519").write_text("SSH KEY", encoding="utf-8")
            mission = runtime.create_mission(objective="work", workspace_root=str(user_ws))
            listed = [f["path"] for f in runtime.list_workspace_files(mission.mission_id)["files"]]
            assert "notes.md" in listed
            assert "private.pem" not in listed
            assert "id_ed25519" not in listed
            with pytest.raises(DotsRuntimeError, match="security policy"):
                runtime.read_workspace_file(mission.mission_id, "private.pem")
            with pytest.raises(DotsRuntimeError, match="security policy"):
                runtime.read_workspace_file(mission.mission_id, "id_ed25519")

            # 4. Pre-existing symlink under sources/ is refused by ingest_sources before read!
            outside = tmp_path / "outside_secret.txt"
            outside.write_text("TOP SECRET", encoding="utf-8")
            (user_ws / "sources").mkdir(exist_ok=True)
            (user_ws / "sources" / "trap.md").symlink_to(outside)
            with pytest.raises(SourceEvidenceError, match="符号链接"):
                runtime.ingest_sources(
                    mission.mission_id,
                    [{"name": "trap.md", "content": "# safe"}],
                )

            # 5. Oversized source snippet refused before full read into memory.
            giant = user_ws / "giant.log"
            giant.write_bytes(b"a" * (MAX_SOURCE_UPLOAD_BYTES * 2 + 1024))
            with pytest.raises(SourceEvidenceError, match="exceeds preview limit"):
                extract_source_snippet(user_ws, "giant.log")
        finally:
            runtime.close()
