"""Zero-SDK declarative MCP Hub and visual Connector Vault catalog for Dae-Wings.

Security & layering invariants:
- Zero third-party SDKs: exclusively wraps `StdioMcpTransport`, `HttpMcpTransport`, and `McpClient`.
- Zero raw secrets on disk: `.service/connectors.json` and `.service/mcp_servers.json` store ONLY
  non-secret declarative metadata (`0o600`). Connector credentials live exclusively in OS Keychain,
  explicitly allowlisted environment variables, or session-only ephemeral memory (never written to disk).
- Least-privilege tool & domain binding: MCP servers bound to a connector resolve credentials ONLY
  through `ConnectorVault.resolve_for_tool()` / `build_auth_headers()` using scoped tool name
  `mcp:<server_id>` (and egress-checked URL for HTTP servers).
- Conservative risk & sticky taint: discovered MCP tools register as `mcp.<server_id>.<tool_name>`
  with default risk `EXTERNAL_MUTATING` (L2) and `produces_tainted_output=True`, and 100% of tool
  outputs/errors are scrubbed via `ConnectorVault.scrub_text()` before returning to the model loop.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from daedalus.domain.canonical import canonical_json
from daedalus.domain.ids import utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.mcp_client import (
    HttpMcpTransport,
    McpClient,
    McpError,
    McpTransport,
    StdioMcpTransport,
    _format_mcp_content,
)
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.fs_atomic import atomic_json
from daedalus.infrastructure.keychain import SecureCredentialError
from daedalus.infrastructure.redact import assert_clean, is_secret_key, redact_text, register_secret_value, registered_secret_values
from daedalus.security.connectors import ConnectorError, ConnectorSpec, ConnectorVault
from daedalus.security.outbound import SecretInPayload, assert_outbound_clean, scan_text

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_KEYCHAIN_ACCOUNT_RE = re.compile(r"^(?:conn:)?[a-z0-9][a-z0-9_.:-]{0,63}$", re.IGNORECASE)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_HEADER_PREFIX_RE = re.compile(r"^(?:[A-Za-z0-9._-]{1,24}\s?)?$")
_FORBIDDEN_CONNECTOR_ENV_RE = re.compile(
    r"^(?:DAEDALUS_OWNER_|DAEDALUS_ACCESS_|DAEDALUS_WEBHOOK_|SSH_|GPG_|KUBE|AWS_SESSION_)",
    re.IGNORECASE,
)
_VALID_RISKS = {level.value: level for level in ActionRiskLevel}


class McpHubError(DaedalusError):
    code = "mcp_hub_error"


class LayeredConnectorEnv(Mapping[str, str]):
    """Thread-safe view layering volatile session secrets over `os.environ` without touching disk."""

    def __init__(self, base: Mapping[str, str] | None = None) -> None:
        self._base = base
        self._ephemeral: dict[str, str] = {}
        self._lock = threading.RLock()

    def set_ephemeral(self, key: str, value: str) -> None:
        with self._lock:
            self._ephemeral[key] = value
        register_secret_value(value)

    def clear_ephemeral(self, key: str) -> None:
        with self._lock:
            self._ephemeral.pop(key, None)

    def has_ephemeral(self, key: str) -> bool:
        with self._lock:
            return bool(self._ephemeral.get(key))

    def get_ephemeral(self, key: str) -> str | None:
        with self._lock:
            return self._ephemeral.get(key)

    def _backing(self) -> Mapping[str, str]:
        return os.environ if self._base is None else self._base

    def __getitem__(self, key: str) -> str:
        with self._lock:
            if key in self._ephemeral:
                return self._ephemeral[key]
        return self._backing()[key]

    def __iter__(self) -> Iterator[str]:
        with self._lock:
            keys = set(self._ephemeral.keys())
        keys.update(self._backing().keys())
        return iter(keys)

    def __len__(self) -> int:
        with self._lock:
            keys = set(self._ephemeral.keys())
        keys.update(self._backing().keys())
        return len(keys)


def _chmod_private(path: Path) -> None:
    if os.name == "posix":
        with suppress(OSError):
            os.chmod(path, 0o600)


def _validate_slug(raw: str, *, label: str) -> str:
    clean = str(raw or "").strip().lower()
    if not _ID_RE.match(clean):
        raise McpHubError(f"{label} must match ^[a-z0-9][a-z0-9_-]{{0,39}}$ (got {raw!r})")
    return clean


def _validate_env_name(raw: str, *, allow_empty: bool = True) -> str:
    clean = str(raw or "").strip()
    if not clean:
        if allow_empty:
            return ""
        raise McpHubError("secret_env must be non-empty")
    if not _ENV_NAME_RE.match(clean) or _FORBIDDEN_CONNECTOR_ENV_RE.search(clean):
        raise McpHubError(f"invalid or restricted environment variable name: {clean!r}")
    return clean


def _parse_risk(raw: str, *, default: ActionRiskLevel = ActionRiskLevel.EXTERNAL_MUTATING) -> ActionRiskLevel:
    clean = str(raw or "").strip().lower()
    if not clean:
        return default
    if clean not in _VALID_RISKS:
        raise McpHubError(f"unsupported risk_level {raw!r}; expected one of {sorted(_VALID_RISKS)}")
    return _VALID_RISKS[clean]


@dataclass(frozen=True, slots=True)
class McpServerConfig:
    """Declarative zero-SDK MCP server entry persisted without secrets."""

    server_id: str
    name: str
    transport: str  # "stdio" | "http"
    command: tuple[str, ...] = ()
    cwd: str = ""
    url: str = ""
    allowed_domains: tuple[str, ...] = ()
    allow_loopback: bool = False
    connector_id: str = ""
    secret_env_name: str = ""
    default_risk: ActionRiskLevel = ActionRiskLevel.EXTERNAL_MUTATING
    risk_overrides: tuple[tuple[str, ActionRiskLevel], ...] = ()
    tainted_output: bool = True
    enabled: bool = True
    timeout_sec: float = 15.0
    cached_tools: tuple[dict[str, Any], ...] = ()
    last_probed_at: str = ""
    last_error: str = ""

    def risk_for_tool(self, remote_tool_name: str) -> ActionRiskLevel:
        for name, level in self.risk_overrides:
            if name == remote_tool_name:
                return level
        return self.default_risk

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_id": self.server_id,
            "name": self.name,
            "transport": self.transport,
            "command": list(self.command),
            "cwd": self.cwd,
            "url": self.url,
            "allowed_domains": list(self.allowed_domains),
            "allow_loopback": bool(self.allow_loopback),
            "connector_id": self.connector_id,
            "secret_env_name": self.secret_env_name,
            "default_risk": self.default_risk.value,
            "risk_overrides": {k: v.value for k, v in self.risk_overrides},
            "tainted_output": bool(self.tainted_output),
            "enabled": bool(self.enabled),
            "timeout_sec": float(self.timeout_sec),
            "cached_tools": [dict(t) for t in self.cached_tools],
            "last_probed_at": self.last_probed_at,
            "last_error": self.last_error,
        }

    def describe(self) -> dict[str, Any]:
        data = self.to_dict()
        tools_view = []
        for raw_t in self.cached_tools:
            rname = str(raw_t.get("name") or "").strip()
            if not rname:
                continue
            tools_view.append(
                {
                    "name": rname,
                    "registered_name": f"mcp.{self.server_id}.{rname}",
                    "description": str(raw_t.get("description") or ""),
                    "risk_level": self.risk_for_tool(rname).value,
                    "tainted_output": bool(self.tainted_output),
                }
            )
        data["tools"] = tools_view
        data["tools_count"] = len(tools_view)
        return data

    @staticmethod
    def from_dict(raw: dict[str, Any]) -> McpServerConfig:
        server_id = _validate_slug(str(raw.get("server_id") or ""), label="server_id")
        transport = str(raw.get("transport") or "").strip().lower()
        if transport not in {"stdio", "http"}:
            raise McpHubError(f"unsupported MCP transport {transport!r}; expected 'stdio' or 'http'")
        name = str(raw.get("name") or server_id).strip()[:80] or server_id
        command = tuple(str(x).strip() for x in (raw.get("command") or ()) if str(x).strip())
        cwd = str(raw.get("cwd") or "").strip()
        url = str(raw.get("url") or "").strip()
        allowed_domains = tuple(str(d).strip().lower() for d in (raw.get("allowed_domains") or ()) if str(d).strip())
        allow_loopback = bool(raw.get("allow_loopback", False))
        connector_id = str(raw.get("connector_id") or "").strip().lower()
        if connector_id:
            connector_id = _validate_slug(connector_id, label="connector_id")
        secret_env_name = _validate_env_name(str(raw.get("secret_env_name") or ""), allow_empty=True)
        default_risk = _parse_risk(str(raw.get("default_risk") or ""), default=ActionRiskLevel.EXTERNAL_MUTATING)
        raw_overrides = raw.get("risk_overrides") or {}
        overrides: list[tuple[str, ActionRiskLevel]] = []
        if isinstance(raw_overrides, dict):
            for k, v in sorted(raw_overrides.items()):
                tk = str(k).strip()
                if tk:
                    overrides.append((tk, _parse_risk(str(v), default=default_risk)))
        tainted_output = bool(raw.get("tainted_output", True))
        enabled = bool(raw.get("enabled", True))
        timeout_sec = max(1.0, min(float(raw.get("timeout_sec", 15.0) or 15.0), 120.0))
        cached_raw = raw.get("cached_tools") or ()
        cached_tools: list[dict[str, Any]] = []
        if isinstance(cached_raw, list):
            for item in cached_raw[:100]:
                if isinstance(item, dict) and str(item.get("name") or "").strip():
                    cached_tools.append(
                        {
                            "name": str(item["name"]).strip(),
                            "description": str(item.get("description") or "")[:400],
                            "inputSchema": item.get("inputSchema") if isinstance(item.get("inputSchema"), dict) else {"type": "object"},
                        }
                    )

        if transport == "stdio":
            if not command or len(command) > 32:
                raise McpHubError("stdio MCP server requires 1–32 argv command entries")
        else:
            if not url:
                raise McpHubError("http MCP server requires a non-empty url")
            if not allowed_domains and not allow_loopback:
                raise McpHubError("http MCP server requires allowed_domains (or explicit allow_loopback=True)")

        return McpServerConfig(
            server_id=server_id,
            name=name,
            transport=transport,
            command=command,
            cwd=cwd,
            url=url,
            allowed_domains=allowed_domains,
            allow_loopback=allow_loopback,
            connector_id=connector_id,
            secret_env_name=secret_env_name,
            default_risk=default_risk,
            risk_overrides=tuple(overrides),
            tainted_output=tainted_output,
            enabled=enabled,
            timeout_sec=timeout_sec,
            cached_tools=tuple(cached_tools),
            last_probed_at=str(raw.get("last_probed_at") or ""),
            last_error=str(raw.get("last_error") or "")[:300],
        )


TransportFactory = Callable[[McpServerConfig, dict[str, str], dict[str, str]], McpTransport]


_ALLOWED_REF_FIELDS = frozenset({"secret_env", "secret_env_name", "keychain_account", "connector_id"})
_ALLOWED_ENUM_MAP_FIELDS = frozenset({"risk_overrides"})
_CLI_SECRET_FLAGS = frozenset(
    {
        "--token",
        "--api-key",
        "--apikey",
        "--api_key",
        "--secret",
        "--secret-key",
        "--password",
        "--passwd",
        "--auth",
        "--bearer",
        "--credential",
        "--access-token",
        "--access_token",
    }
)
_URL_SECRET_QUERY_KEYS = frozenset(
    {"key", "api_key", "apikey", "token", "access_token", "secret", "password", "passwd", "auth", "credential"}
)


def _validate_header_name(raw: str, *, where: str) -> str:
    clean = str(raw or "Authorization").strip()
    if not clean:
        clean = "Authorization"
    if not _HEADER_NAME_RE.match(clean):
        raise SecretInPayload(f"{where}: header_name 仅允许合法 HTTP 头字段名（字母/数字/连字符），不得携带自由文本或明文凭据")
    if scan_text(clean):
        raise SecretInPayload(f"{where}: header_name 疑似包含明文凭据，已拒绝")
    assert_outbound_clean(clean, where=f"{where}:header_name")
    return clean


def _validate_header_prefix(raw: str, *, where: str) -> str:
    val = str(raw if raw is not None else "Bearer ")
    if val and not _HEADER_PREFIX_RE.match(val):
        raise SecretInPayload(f"{where}: header_prefix 不得包含明文凭据，请仅填写认证前缀（如 'Bearer '）")
    if val and scan_text(val):
        raise SecretInPayload(f"{where}: header_prefix 疑似包含明文凭据，已拒绝")
    if val:
        assert_outbound_clean(val, where=f"{where}:header_prefix")
    return val


def _strip_allowed_reference_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in _ALLOWED_REF_FIELDS:
                out[k] = ""
            elif k in _ALLOWED_ENUM_MAP_FIELDS and isinstance(v, dict):
                # Keep tool names visible for value-pattern scans while stripping validated ActionRiskLevel enum values.
                out[k] = [str(tk) for tk in v]
            else:
                out[k] = _strip_allowed_reference_keys(v)
        return out
    if isinstance(obj, list):
        return [_strip_allowed_reference_keys(item) for item in obj]
    return obj


def _assert_clean_mcp_config(
    payload: Any,
    *,
    where: str,
    extra_secrets: Sequence[str] = (),
) -> None:
    """Refuse plaintext secrets in ALL non-secret MCP/connector metadata, headers, URLs, CLI args, and JSON (SEC-04)."""
    if isinstance(payload, dict):
        if "header_name" in payload and payload.get("header_name") is not None:
            _validate_header_name(str(payload.get("header_name") or ""), where=where)
        if "header_prefix" in payload and payload.get("header_prefix") is not None:
            _validate_header_prefix(str(payload.get("header_prefix") or ""), where=where)
        # Validate strictly-scoped reference identifiers individually before stripping their JSON keys.
        for ref_key in ("secret_env", "secret_env_name"):
            ref_val = payload.get(ref_key)
            if isinstance(ref_val, str) and ref_val.strip() and (not _ENV_NAME_RE.match(ref_val.strip()) or scan_text(ref_val)):
                raise SecretInPayload(f"{where}: {ref_key} 必须为合法非敏感环境变量名")
        kc_val = payload.get("keychain_account")
        if isinstance(kc_val, str) and kc_val.strip() and (not _KEYCHAIN_ACCOUNT_RE.match(kc_val.strip()) or scan_text(kc_val)):
            raise SecretInPayload(f"{where}: keychain_account 必须为合法非敏感钥匙串账号引用")
        cid_val = payload.get("connector_id")
        if isinstance(cid_val, str) and cid_val.strip() and (not _ID_RE.match(cid_val.strip().lower()) or scan_text(cid_val)):
            raise SecretInPayload(f"{where}: connector_id 必须为合法非敏感连接器标识")
        url_val = payload.get("url")
        if isinstance(url_val, str) and url_val.strip():
            parsed = urllib.parse.urlsplit(url_val)
            if parsed.username or parsed.password:
                raise SecretInPayload(f"{where}: MCP URL 不得内嵌用户名/密码凭据，请通过 Connector Vault 引用")
            for qk, qv in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                if qv and (qk.strip().lower() in _URL_SECRET_QUERY_KEYS or is_secret_key(qk)):
                    raise SecretInPayload(f"{where}: MCP URL 查询参数疑似包含明文凭据（{qk}），请改用 Connector Vault")
        cmd_val = payload.get("command")
        if isinstance(cmd_val, (list, tuple)):
            args_list = [str(a) for a in cmd_val]
            for idx, arg in enumerate(args_list):
                low_arg = arg.strip().lower()
                if "=" in arg:
                    lhs, rhs = arg.split("=", 1)
                    lhs_clean = lhs.strip().lstrip("-").replace("-", "_")
                    if rhs.strip() and (lhs.strip().lower() in _CLI_SECRET_FLAGS or is_secret_key(lhs_clean)):
                        raise SecretInPayload(f"{where}: stdio 命令参数疑似包含明文凭据，请改用 secret_env / Connector Vault")
                elif low_arg in _CLI_SECRET_FLAGS and idx + 1 < len(args_list) and args_list[idx + 1].strip():
                    raise SecretInPayload(f"{where}: stdio 命令参数 {low_arg} 不得携带明文凭据，请改用 secret_env / Connector Vault")

    stripped = _strip_allowed_reference_keys(payload)
    stripped_json = json.dumps(stripped, ensure_ascii=False, sort_keys=True)
    raw_serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    secret_candidates = list(registered_secret_values())
    for extra in extra_secrets:
        s = str(extra or "").strip()
        if len(s) >= 6:
            secret_candidates.append(s)
    for dyn_secret in secret_candidates:
        if dyn_secret and dyn_secret in raw_serialized:
            raise SecretInPayload(f"{where}: 配置载荷包含明文凭据，已拒绝落盘；请仅通过 Connector Vault 引用凭据")
    findings = scan_text(stripped_json)
    if findings:
        kinds = ", ".join(sorted({f.kind for f in findings}))
        raise SecretInPayload(f"{where}: 配置载荷检测到疑似明文凭据（{kinds}），已拒绝落盘；请仅通过 Connector Vault 引用凭据")
    assert_outbound_clean(stripped_json, where=where)


@dataclass
class _PooledMcpConnection:
    """Pooled live MCP client/transport keyed strictly by `(server_id, auth_digest)`."""

    server_id: str
    auth_digest: str
    client: McpClient
    transport: McpTransport
    created_at: float
    last_used_at: float
    config_gen: int = 0
    cred_gen: int = 0
    active_leases: int = 0
    retired: bool = False
    lock: threading.RLock = field(default_factory=threading.RLock)

    def is_alive(self) -> bool:
        if getattr(self.transport, "is_alive", True) is False:
            return False
        proc = getattr(self.transport, "_proc", None)
        if proc is not None:
            return proc.poll() is None
        return True

    def close(self) -> None:
        with suppress(Exception):
            self.client.close()
        with suppress(Exception):
            self.transport.close()


def _mcp_tool_matches_allowlist(tool_name: str, allowed_tools: Sequence[str] | None) -> bool:
    if not allowed_tools:
        return True
    for pat in allowed_tools:
        if pat == tool_name or pat == "mcp.*":
            return True
        if pat.endswith(".*") and pat.startswith("mcp.") and tool_name.startswith(pat[:-1]):
            return True
    return False


def _server_endpoint_signature(cfg: McpServerConfig) -> tuple[Any, ...]:
    return (
        cfg.transport,
        cfg.command,
        cfg.cwd,
        cfg.url,
        cfg.allowed_domains,
        bool(cfg.allow_loopback),
        cfg.connector_id,
        cfg.secret_env_name,
    )


def _close_pool_entries(entries: Sequence[_PooledMcpConnection]) -> None:
    for entry in entries:
        entry.close()


class McpConnectorHub:
    """Persistent declarative registry for ConnectorVault specs and zero-SDK MCP servers."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        connectors: ConnectorVault,
        layered_env: LayeredConnectorEnv | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        transport_factory: TransportFactory | None = None,
        pool_idle_ttl_sec: float = 300.0,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.connectors = connectors
        self._layered_env = layered_env
        self._dns_resolver = dns_resolver
        self._transport_factory = transport_factory
        self._pool_idle_ttl_sec = max(0.0, float(pool_idle_ttl_sec))
        self._service_dir = self.workspace_root / ".service"
        self._connectors_path = self._service_dir / "connectors.json"
        self._mcp_path = self._service_dir / "mcp_servers.json"
        self._lock = threading.RLock()
        self._connector_meta: dict[str, dict[str, Any]] = {}
        self._servers: dict[str, McpServerConfig] = {}
        self._server_gen: dict[str, int] = {}
        self._server_cred_gen: dict[str, int] = {}
        self._server_latest_digest: dict[str, str] = {}
        self._server_connect_locks: dict[str, threading.RLock] = {}
        self._closed = False
        self._pool: dict[tuple[str, str], _PooledMcpConnection] = {}
        self._pool_hits = 0
        self._pool_misses = 0
        self._pool_evictions = 0
        self._finalizer = weakref.finalize(self, _close_pool_entries, [])
        self._load_all()

    def _connect_lock_for(self, server_id: str) -> threading.RLock:
        with self._lock:
            lock = self._server_connect_locks.get(server_id)
            if lock is None:
                lock = threading.RLock()
                self._server_connect_locks[server_id] = lock
            return lock

    def _bump_server_gen_locked(self, server_id: str) -> int:
        next_gen = self._server_gen.get(server_id, 0) + 1
        self._server_gen[server_id] = next_gen
        self._server_cred_gen[server_id] = self._server_cred_gen.get(server_id, 0) + 1
        self._server_latest_digest.pop(server_id, None)
        return next_gen

    def _scrub_tool_entry(self, raw_tool: Mapping[str, Any]) -> dict[str, Any] | None:
        raw_name = self.connectors.scrub_text(redact_text(str(raw_tool.get("name") or ""))).strip()[:120]
        if not raw_name:
            return None
        desc = self.connectors.scrub_text(redact_text(str(raw_tool.get("description") or "")))[:400]
        schema_raw = raw_tool.get("inputSchema")
        schema = (
            self.connectors.scrub_payload(schema_raw)
            if isinstance(schema_raw, dict)
            else {"type": "object"}
        )
        cleaned = {"name": raw_name, "description": desc, "inputSchema": schema}
        # Double-check serialized metadata carries zero plaintext credentials before persistence/exposure.
        assert_clean(json.dumps(cleaned, ensure_ascii=False), where="mcp_probe_tool_metadata")
        return cleaned

    def _describe_server_scrubbed(self, cfg: McpServerConfig) -> dict[str, Any]:
        return self.connectors.scrub_payload(cfg.describe())

    def _refresh_finalizer_locked(self) -> None:
        self._finalizer.detach()
        self._finalizer = weakref.finalize(self, _close_pool_entries, list(self._pool.values()))

    @staticmethod
    def _compute_auth_digest(
        cfg: McpServerConfig,
        headers: Mapping[str, str],
        env_extra: Mapping[str, str],
    ) -> str:
        """Compute non-secret SHA-256 auth & config fingerprint for `(server_id, auth_digest)` pooling."""
        headers_digest = hashlib.sha256(
            canonical_json({str(k): str(v) for k, v in sorted(headers.items())}).encode("utf-8")
        ).hexdigest()
        env_digest = hashlib.sha256(
            canonical_json({str(k): str(v) for k, v in sorted(env_extra.items())}).encode("utf-8")
        ).hexdigest()
        fingerprint = {
            "transport": cfg.transport,
            "command": list(cfg.command),
            "cwd": cfg.cwd,
            "url": cfg.url,
            "allowed_domains": list(cfg.allowed_domains),
            "allow_loopback": bool(cfg.allow_loopback),
            "connector_id": cfg.connector_id,
            "secret_env_name": cfg.secret_env_name,
            "resolved_headers_digest": headers_digest,
            "resolved_env_digest": env_digest,
        }
        return hashlib.sha256(canonical_json(fingerprint).encode("utf-8")).hexdigest()

    def _pop_server_connections_locked(
        self,
        server_id: str,
        *,
        keep_auth_digest: str | None = None,
    ) -> list[_PooledMcpConnection]:
        to_close: list[_PooledMcpConnection] = []
        for key in list(self._pool):
            sid, digest = key
            if sid == server_id and (keep_auth_digest is None or digest != keep_auth_digest):
                entry = self._pool.pop(key, None)
                if entry is not None:
                    to_close.append(entry)
                    self._pool_evictions += 1
        if to_close:
            self._refresh_finalizer_locked()
        return to_close

    def _evict_servers_for_connector(self, connector_id: str) -> int:
        to_close: list[_PooledMcpConnection] = []
        with self._lock:
            affected_servers = [
                sid for sid, cfg in self._servers.items() if cfg.connector_id == connector_id
            ]
            for sid in affected_servers:
                self._bump_server_gen_locked(sid)
                to_close.extend(self._pop_server_connections_locked(sid))
        _close_pool_entries(to_close)
        return len(to_close)

    def _evict_server(self, server_id: str) -> int:
        with self._lock:
            self._bump_server_gen_locked(server_id)
            to_close = self._pop_server_connections_locked(server_id)
        _close_pool_entries(to_close)
        return len(to_close)

    def evict_idle(self, *, now: float | None = None) -> int:
        """Destroy all IDLE pooled connections whose idle time exceeds `pool_idle_ttl_sec` (never kills active leases)."""
        ts = time.monotonic() if now is None else float(now)
        to_close: list[_PooledMcpConnection] = []
        with self._lock:
            for key in list(self._pool):
                entry = self._pool[key]
                is_dead = not entry.is_alive()
                is_idle_expired = entry.active_leases == 0 and (ts - entry.last_used_at) > self._pool_idle_ttl_sec
                if is_dead or is_idle_expired:
                    popped = self._pool.pop(key, None)
                    if popped is not None:
                        popped.retired = True
                        to_close.append(popped)
                        self._pool_evictions += 1
            if to_close:
                self._refresh_finalizer_locked()
        _close_pool_entries(to_close)
        return len(to_close)

    def close(self) -> None:
        """Mark hub closed (blocking new borrows/commits) and destroy all pooled MCP connections immediately."""
        with self._lock:
            self._closed = True
            for sid in set(self._servers) | set(self._server_gen) | {k[0] for k in self._pool}:
                self._bump_server_gen_locked(sid)
            to_close = list(self._pool.values())
            for entry in to_close:
                entry.retired = True
            self._pool.clear()
            self._pool_evictions += len(to_close)
            self._refresh_finalizer_locked()
        _close_pool_entries(to_close)

    def pool_stats(self) -> dict[str, Any]:
        """Return credential-free pool observability counters."""
        with self._lock:
            return {
                "active_connections": len(self._pool),
                "pool_keys": [(sid, digest[:12]) for sid, digest in sorted(self._pool)],
                "pool_hits": self._pool_hits,
                "pool_misses": self._pool_misses,
                "pool_evictions": self._pool_evictions,
                "idle_ttl_sec": self._pool_idle_ttl_sec,
            }

    def __enter__(self) -> McpConnectorHub:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------------------------------------------------------- persistence
    def _ensure_safe_service_file(self, path: Path) -> None:
        if path.parent.is_symlink() or path.is_symlink():
            raise McpHubError(f"refusing symlinked configuration path: {path.name}")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _load_all(self) -> None:
        with self._lock:
            self._load_connectors_locked()
            self._load_servers_locked()

    def _load_connectors_locked(self) -> None:
        if not self._connectors_path.is_file() or self._connectors_path.is_symlink():
            return
        try:
            raw = json.loads(self._connectors_path.read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError):
            return
        if not isinstance(raw, list):
            return
        for row in raw:
            if not isinstance(row, dict):
                continue
            try:
                spec = ConnectorSpec(
                    connector_id=_validate_slug(str(row.get("connector_id") or ""), label="connector_id"),
                    allowed_tools=tuple(str(t).strip() for t in (row.get("allowed_tools") or ()) if str(t).strip()),
                    allowed_domains=tuple(str(d).strip().lower() for d in (row.get("allowed_domains") or ()) if str(d).strip()),
                    secret_env=_validate_env_name(str(row.get("secret_env") or ""), allow_empty=True),
                    keychain_account=str(row.get("keychain_account") or "").strip(),
                    header_name=str(row.get("header_name") or "Authorization").strip() or "Authorization",
                    header_prefix=str(row.get("header_prefix", "Bearer ")),
                )
                self.connectors.register(spec)
                self._connector_meta[spec.connector_id] = {
                    "name": str(row.get("name") or spec.connector_id).strip()[:80],
                    "description": str(row.get("description") or "").strip()[:240],
                    "updated_at": str(row.get("updated_at") or ""),
                }
            except (ConnectorError, McpHubError):
                continue

    def _save_connectors_locked(self) -> None:
        self._ensure_safe_service_file(self._connectors_path)
        rows: list[dict[str, Any]] = []
        for cid in sorted(self._connector_meta):
            spec = self.connectors.get(cid)
            if spec is None:
                continue
            meta = self._connector_meta[cid]
            rows.append(
                {
                    "connector_id": spec.connector_id,
                    "name": meta.get("name") or spec.connector_id,
                    "description": meta.get("description") or "",
                    "allowed_tools": list(spec.allowed_tools),
                    "allowed_domains": list(spec.allowed_domains),
                    "secret_env": spec.secret_env,
                    "keychain_account": spec.keychain_account,
                    "header_name": spec.header_name,
                    "header_prefix": spec.header_prefix,
                    "updated_at": meta.get("updated_at") or utc_now(),
                }
            )
        for row in rows:
            _assert_clean_mcp_config(row, where="connectors.json")
        atomic_json(self._connectors_path, rows)
        _chmod_private(self._connectors_path)

    def _load_servers_locked(self) -> None:
        if not self._mcp_path.is_file() or self._mcp_path.is_symlink():
            return
        try:
            raw = json.loads(self._mcp_path.read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError):
            return
        if not isinstance(raw, list):
            return
        loaded: dict[str, McpServerConfig] = {}
        for item in raw:
            if not isinstance(item, dict):
                continue
            try:
                cfg = McpServerConfig.from_dict(item)
                loaded[cfg.server_id] = cfg
            except McpHubError:
                continue
        self._servers = loaded

    def _save_servers_locked(self) -> None:
        self._ensure_safe_service_file(self._mcp_path)
        rows = [self._servers[k].to_dict() for k in sorted(self._servers)]
        for row in rows:
            _assert_clean_mcp_config(row, where="mcp_servers.json")
        atomic_json(self._mcp_path, rows)
        _chmod_private(self._mcp_path)

    # ---------------------------------------------------------- connector vault API
    def list_connectors(self) -> list[dict[str, Any]]:
        base = self.connectors.list_connectors()
        with self._lock:
            meta_copy = {k: dict(v) for k, v in self._connector_meta.items()}
            keychain_supported = bool(getattr(self.connectors._keychain, "supported", False))
        enriched: list[dict[str, Any]] = []
        for item in base:
            cid = str(item.get("connector_id") or "")
            meta = meta_copy.get(cid, {})
            avail = bool(item.get("available", False))
            env_name = str(item.get("secret_env") or "")
            storage = "unconfigured"
            if avail:
                if self._layered_env is not None and env_name and self._layered_env.has_ephemeral(env_name):
                    storage = "session_memory"
                elif item.get("has_keychain_account") and keychain_supported:
                    storage = "keychain"
                else:
                    storage = "env"
            enriched.append(
                {
                    **item,
                    "name": meta.get("name") or cid,
                    "description": meta.get("description") or "",
                    "credential_present": avail,
                    "storage": storage,
                    "managed": cid in meta_copy,
                    "keychain_supported": keychain_supported,
                }
            )
        return enriched

    def upsert_connector(
        self,
        *,
        connector_id: str,
        name: str = "",
        description: str = "",
        allowed_tools: Sequence[str],
        allowed_domains: Sequence[str] = (),
        secret_env: str = "",
        header_name: str = "Authorization",
        header_prefix: str = "Bearer ",
        secret_value: str = "",
        persist_secret: bool = True,
    ) -> dict[str, Any]:
        cid = _validate_slug(connector_id, label="connector_id")
        clean_tools = tuple(dict.fromkeys(str(t).strip() for t in allowed_tools if str(t).strip()))
        if not clean_tools:
            raise ConnectorError("at least one allowed_tools entry is required (e.g. 'mcp:github' or 'browser_interact')")
        clean_domains = tuple(dict.fromkeys(str(d).strip().lower() for d in allowed_domains if str(d).strip()))
        clean_env = _validate_env_name(secret_env, allow_empty=True)
        clean_header = _validate_header_name(str(header_name or "Authorization").strip()[:64], where=f"connector_config:{cid}")
        clean_prefix = _validate_header_prefix(
            str(header_prefix if header_prefix is not None else "Bearer ")[:32],
            where=f"connector_config:{cid}",
        )
        raw_secret = str(secret_value or "").strip()
        clean_name = str(name or cid).strip()[:80] or cid
        clean_desc = str(description or "").strip()[:240]

        keychain = self.connectors._keychain
        keychain_supported = bool(getattr(keychain, "supported", False))
        existing = self.connectors.get(cid)
        old_kc_account = existing.keychain_account if existing is not None else ""
        old_secret_env = existing.secret_env if existing is not None else ""
        kc_account = old_kc_account

        # Compute target storage binding BEFORE mutating keychain, memory, vault, or disk.
        target_env = clean_env
        if raw_secret:
            if persist_secret:
                if not keychain_supported:
                    self._evict_servers_for_connector(cid)
                    raise ConnectorError(
                        "当前系统钥匙串不可用，拒绝将凭据明文落盘；请改用环境变量（secret_env）或取消勾选持久保存以仅保存在当前内存会话中。"
                    )
                kc_account = f"conn:{cid}"
            else:
                if not target_env:
                    target_env = f"DAEDALUS_CONN_{cid.upper().replace('-', '_')}_TOKEN"
                if self._layered_env is None:
                    self._evict_servers_for_connector(cid)
                    raise ConnectorError("ephemeral connector memory storage is unavailable")
                kc_account = ""
        elif not persist_secret and target_env:
            kc_account = ""
        elif not target_env and not kc_account:
            if keychain_supported:
                kc_account = f"conn:{cid}"
            else:
                target_env = f"DAEDALUS_CONN_{cid.upper().replace('-', '_')}_TOKEN"

        # Validate ALL non-secret metadata + incoming `secret_value` BEFORE any mutation (SEC-04).
        _assert_clean_mcp_config(
            {
                "connector_id": cid,
                "name": clean_name,
                "description": clean_desc,
                "allowed_tools": list(clean_tools),
                "allowed_domains": list(clean_domains),
                "secret_env": target_env,
                "keychain_account": kc_account,
                "header_name": clean_header,
                "header_prefix": clean_prefix,
            },
            where=f"connector_config:{cid}",
            extra_secrets=(raw_secret,) if raw_secret else (),
        )

        # Snapshot prior keychain, ephemeral memory, vault, and metadata state for atomic rollback on failure.
        old_meta = dict(self._connector_meta[cid]) if cid in self._connector_meta else None
        old_kc_values: dict[str, str | None] = {}
        if keychain_supported:
            for acc in {acc for acc in (old_kc_account, kc_account) if acc}:
                try:
                    old_kc_values[acc] = keychain.get(acc)
                except SecureCredentialError:
                    old_kc_values[acc] = None
        old_ephemeral: dict[str, str | None] = {}
        if self._layered_env is not None:
            for env_name in {e for e in (target_env, old_secret_env) if e}:
                old_ephemeral[env_name] = self._layered_env.get_ephemeral(env_name)

        spec = ConnectorSpec(
            connector_id=cid,
            allowed_tools=clean_tools,
            allowed_domains=clean_domains,
            secret_env=target_env,
            keychain_account=kc_account,
            header_name=clean_header,
            header_prefix=clean_prefix,
        )

        def _rollback_connector_state_locked() -> None:
            with self.connectors._lock:
                if existing is None:
                    self.connectors._connectors.pop(cid, None)
                else:
                    self.connectors._connectors[cid] = existing
            if old_meta is None:
                self._connector_meta.pop(cid, None)
            else:
                self._connector_meta[cid] = old_meta
            if keychain_supported:
                for acc, prev_val in old_kc_values.items():
                    with suppress(SecureCredentialError):
                        keychain.delete(acc)
                    if prev_val is not None:
                        with suppress(SecureCredentialError):
                            keychain.put(acc, prev_val)
            if self._layered_env is not None:
                for env_name, prev_val in old_ephemeral.items():
                    if prev_val is None:
                        self._layered_env.clear_ephemeral(env_name)
                    else:
                        self._layered_env.set_ephemeral(env_name, prev_val)

        to_close: list[_PooledMcpConnection] = []
        try:
            with self._lock:
                if raw_secret:
                    register_secret_value(raw_secret)
                    if persist_secret:
                        try:
                            with suppress(SecureCredentialError):
                                keychain.delete(kc_account)
                            if old_kc_account and old_kc_account != kc_account:
                                with suppress(SecureCredentialError):
                                    keychain.delete(old_kc_account)
                            keychain.put(kc_account, raw_secret)
                        except SecureCredentialError as err:
                            _rollback_connector_state_locked()
                            raise ConnectorError(f"写入系统钥匙串失败（未明文落盘）：{err}") from err
                        if self._layered_env is not None:
                            for env_name in {target_env, old_secret_env}:
                                if env_name:
                                    self._layered_env.clear_ephemeral(env_name)
                    else:
                        if old_kc_account and keychain_supported:
                            with suppress(SecureCredentialError):
                                keychain.delete(old_kc_account)
                        if old_secret_env and old_secret_env != target_env:
                            self._layered_env.clear_ephemeral(old_secret_env)
                        self._layered_env.set_ephemeral(target_env, raw_secret)
                elif not persist_secret and target_env:
                    if old_kc_account and keychain_supported:
                        with suppress(SecureCredentialError):
                            keychain.delete(old_kc_account)
                    if self._layered_env is not None:
                        for env_name in {target_env, old_secret_env}:
                            if env_name:
                                self._layered_env.clear_ephemeral(env_name)

                affected = [sid for sid, cfg in self._servers.items() if cfg.connector_id == cid]
                for sid in affected:
                    self._bump_server_gen_locked(sid)
                    to_close.extend(self._pop_server_connections_locked(sid))
                try:
                    self.connectors.register(spec)
                    self._connector_meta[cid] = {
                        "name": clean_name,
                        "description": clean_desc,
                        "updated_at": utc_now(),
                    }
                    self._save_connectors_locked()
                except Exception:
                    _rollback_connector_state_locked()
                    raise
        finally:
            _close_pool_entries(to_close)

        return next(item for item in self.list_connectors() if item["connector_id"] == cid)

    def delete_connector(self, connector_id: str) -> bool:
        cid = _validate_slug(connector_id, label="connector_id")
        to_close: list[_PooledMcpConnection] = []
        try:
            with self._lock:
                spec = self.connectors.get(cid)
                if spec is None and cid not in self._connector_meta:
                    return False
                affected = [sid for sid, cfg in self._servers.items() if cfg.connector_id == cid]
                for sid in affected:
                    self._bump_server_gen_locked(sid)
                    to_close.extend(self._pop_server_connections_locked(sid))
                if spec is not None:
                    if spec.keychain_account and getattr(self.connectors._keychain, "supported", False):
                        with suppress(SecureCredentialError):
                            self.connectors._keychain.delete(spec.keychain_account)
                    if self._layered_env is not None and spec.secret_env:
                        self._layered_env.clear_ephemeral(spec.secret_env)
                    with self.connectors._lock:
                        self.connectors._connectors.pop(cid, None)
                self._connector_meta.pop(cid, None)
                self._save_connectors_locked()
        finally:
            _close_pool_entries(to_close)
        return True

    # ---------------------------------------------------------- MCP server registry API
    def list_servers(self) -> list[dict[str, Any]]:
        with self._lock:
            items = [self._describe_server_scrubbed(self._servers[k]) for k in sorted(self._servers)]
        return items

    def get_server(self, server_id: str) -> McpServerConfig | None:
        clean = str(server_id or "").strip().lower()
        with self._lock:
            return self._servers.get(clean)

    def upsert_server(self, payload: dict[str, Any]) -> dict[str, Any]:
        _assert_clean_mcp_config(payload, where=f"mcp_server_payload:{payload.get('server_id', '')}")
        cfg = McpServerConfig.from_dict(payload)
        _assert_clean_mcp_config(cfg.to_dict(), where=f"mcp_server_config:{cfg.server_id}")
        if cfg.connector_id and self.connectors.get(cfg.connector_id) is None:
            raise McpHubError(f"bound connector {cfg.connector_id!r} does not exist; create it in Connector Vault first")
        to_close: list[_PooledMcpConnection] = []
        try:
            with self._lock:
                prev = self._servers.get(cfg.server_id)
                if (
                    prev is not None
                    and not cfg.cached_tools
                    and prev.transport == cfg.transport
                    and prev.command == cfg.command
                    and prev.url == cfg.url
                ):
                    cfg = replace(
                        cfg,
                        cached_tools=prev.cached_tools,
                        last_probed_at=prev.last_probed_at,
                        last_error=prev.last_error,
                    )
                self._bump_server_gen_locked(cfg.server_id)
                to_close = self._pop_server_connections_locked(cfg.server_id)
                self._servers[cfg.server_id] = cfg
                try:
                    self._save_servers_locked()
                except Exception:
                    if prev is None:
                        self._servers.pop(cfg.server_id, None)
                    else:
                        self._servers[cfg.server_id] = prev
                    raise
        finally:
            _close_pool_entries(to_close)
        return self._describe_server_scrubbed(cfg)

    def toggle_server(self, server_id: str, enabled: bool) -> dict[str, Any]:
        cid = _validate_slug(server_id, label="server_id")
        to_close: list[_PooledMcpConnection] = []
        try:
            with self._lock:
                prev = self._servers.get(cid)
                if prev is None:
                    raise McpHubError(f"unknown MCP server {cid!r}")
                updated = replace(prev, enabled=bool(enabled))
                self._bump_server_gen_locked(cid)
                if not updated.enabled:
                    to_close = self._pop_server_connections_locked(cid)
                self._servers[cid] = updated
                try:
                    self._save_servers_locked()
                except Exception:
                    self._servers[cid] = prev
                    raise
        finally:
            _close_pool_entries(to_close)
        return self._describe_server_scrubbed(updated)

    def delete_server(self, server_id: str) -> bool:
        cid = _validate_slug(server_id, label="server_id")
        to_close: list[_PooledMcpConnection] = []
        try:
            with self._lock:
                prev = self._servers.get(cid)
                if prev is None:
                    return False
                self._bump_server_gen_locked(cid)
                to_close = self._pop_server_connections_locked(cid)
                self._servers.pop(cid, None)
                try:
                    self._save_servers_locked()
                except Exception:
                    self._servers[cid] = prev
                    raise
        finally:
            _close_pool_entries(to_close)
        return True

    def _resolve_server_auth(self, cfg: McpServerConfig) -> tuple[dict[str, str], dict[str, str]]:
        """Resolve scoped `(http_headers, stdio_env)` from ConnectorVault without leaking secrets."""
        headers: dict[str, str] = {}
        env_extra: dict[str, str] = {}
        if not cfg.connector_id:
            return headers, env_extra
        tool_scope = f"mcp:{cfg.server_id}"
        if cfg.transport == "http":
            headers = self.connectors.build_auth_headers(
                cfg.connector_id,
                tool_name=tool_scope,
                target_url=cfg.url,
                method="POST",
                allow_loopback=cfg.allow_loopback,
            )
        else:
            secret = self.connectors.resolve_for_tool(cfg.connector_id, tool_name=tool_scope)
            env_var = cfg.secret_env_name or f"MCP_{cfg.server_id.upper().replace('-', '_')}_TOKEN"
            env_extra[env_var] = secret
        return headers, env_extra

    def _build_client_and_transport(
        self,
        cfg: McpServerConfig,
        headers: dict[str, str],
        env_extra: dict[str, str],
    ) -> tuple[McpClient, McpTransport]:
        if self._transport_factory is not None:
            transport = self._transport_factory(cfg, headers, env_extra)
        elif cfg.transport == "stdio":
            transport = StdioMcpTransport(
                cfg.command,
                cwd=cfg.cwd or None,
                env=env_extra or None,
                timeout_sec=cfg.timeout_sec,
            )
        else:
            transport = HttpMcpTransport(
                cfg.url,
                allowed_domains=cfg.allowed_domains,
                allow_loopback=cfg.allow_loopback,
                headers=headers or None,
                timeout_sec=cfg.timeout_sec,
                dns_resolver=self._dns_resolver,
            )
        return McpClient(transport=transport), transport

    def _open_client(self, cfg: McpServerConfig) -> McpClient:
        headers, env_extra = self._resolve_server_auth(cfg)
        client, _transport = self._build_client_and_transport(cfg, headers, env_extra)
        return client

    def _acquire_pooled_connection(
        self,
        cfg: McpServerConfig,
        *,
        expected_gen: int,
        lease: bool = False,
    ) -> _PooledMcpConnection:
        """Acquire a healthy pooled connection bound to `(server_id, auth_digest, config_gen, cred_gen)`.

        Per-server handshake serialization + post-handshake credential re-verification guarantees
        that a slow handshake for an older external credential can NEVER overwrite a newer pooled
        connection when env/keychain secrets rotate concurrently. Honors hub `_closed` shutdown
        barrier (`A-03`) and `active_leases` protection against TTL eviction (`A-04`).
        """
        with self._lock:
            if self._closed:
                raise McpHubError("MCP connector hub is closed")
        connect_lock = self._connect_lock_for(cfg.server_id)
        with connect_lock:
            with self._lock:
                if self._closed:
                    raise McpHubError("MCP connector hub is closed")
            try:
                headers, env_extra = self._resolve_server_auth(cfg)
            except Exception:
                # Credential resolution failure (revoked/unset env/missing keychain/scope denied) MUST
                # immediately evict and terminate any previously pooled connection for this server.
                self._evict_server(cfg.server_id)
                raise
            auth_digest = self._compute_auth_digest(cfg, headers, env_extra)
            pool_key = (cfg.server_id, auth_digest)
            now = time.monotonic()

            stale_to_close: list[_PooledMcpConnection] = []
            with self._lock:
                if self._closed:
                    raise McpHubError("MCP connector hub is closed")
                cur_cfg = self._servers.get(cfg.server_id)
                cur_gen = self._server_gen.get(cfg.server_id, 0)
                if cur_cfg is None or not cur_cfg.enabled or cur_gen != expected_gen:
                    raise McpHubError(f"MCP server {cfg.server_id!r} configuration changed or disabled during acquire")
                if self._server_latest_digest.get(cfg.server_id) != auth_digest:
                    self._server_cred_gen[cfg.server_id] = self._server_cred_gen.get(cfg.server_id, 0) + 1
                    self._server_latest_digest[cfg.server_id] = auth_digest
                target_cred_gen = self._server_cred_gen.get(cfg.server_id, 0)
                # 1. Evict rotated/mismatched/dead entries immediately; TTL expiry ONLY evicts idle entries (active_leases == 0).
                for key in list(self._pool):
                    sid, digest = key
                    cand = self._pool[key]
                    is_stale_for_server = sid == cfg.server_id and (
                        digest != auth_digest or cand.config_gen != expected_gen or cand.cred_gen != target_cred_gen
                    )
                    is_dead = not cand.is_alive()
                    is_idle_expired = cand.active_leases == 0 and (now - cand.last_used_at) > self._pool_idle_ttl_sec
                    if is_stale_for_server or is_dead or is_idle_expired:
                        popped = self._pool.pop(key, None)
                        if popped is not None:
                            popped.retired = True
                            stale_to_close.append(popped)
                            self._pool_evictions += 1
                if stale_to_close:
                    self._refresh_finalizer_locked()
                existing = self._pool.get(pool_key)
                if (
                    existing is not None
                    and not existing.retired
                    and existing.is_alive()
                    and existing.config_gen == expected_gen
                    and existing.cred_gen == target_cred_gen
                ):
                    existing.last_used_at = now
                    if lease:
                        existing.active_leases += 1
                    self._pool_hits += 1
                    hit = existing
                else:
                    hit = None
            _close_pool_entries(stale_to_close)
            if hit is not None:
                return hit

            # Build & initialize fresh connection serialized per server (never holding global hub lock).
            client, transport = self._build_client_and_transport(cfg, headers, env_extra)
            try:
                client.initialize()
            except Exception:
                with suppress(Exception):
                    client.close()
                with suppress(Exception):
                    transport.close()
                raise

            # Re-verify external env/keychain credential freshness AFTER handshake before committing.
            try:
                post_headers, post_env = self._resolve_server_auth(cfg)
                post_digest = self._compute_auth_digest(cfg, post_headers, post_env)
            except Exception:
                with suppress(Exception):
                    client.close()
                with suppress(Exception):
                    transport.close()
                self._evict_server(cfg.server_id)
                raise
            if post_digest != auth_digest:
                with suppress(Exception):
                    client.close()
                with suppress(Exception):
                    transport.close()
                self._evict_server(cfg.server_id)
                raise McpHubError(
                    f"MCP server {cfg.server_id!r} credentials rotated during handshake; stale connection closed"
                )

            created = _PooledMcpConnection(
                server_id=cfg.server_id,
                auth_digest=auth_digest,
                client=client,
                transport=transport,
                created_at=now,
                last_used_at=time.monotonic(),
                config_gen=expected_gen,
                cred_gen=target_cred_gen,
            )
            replaced: list[_PooledMcpConnection] = []
            aborted = False
            aborted_closed = False
            with self._lock:
                cur_cfg = self._servers.get(cfg.server_id)
                cur_gen = self._server_gen.get(cfg.server_id, 0)
                cur_cred_gen = self._server_cred_gen.get(cfg.server_id, 0)
                if self._closed:
                    created.retired = True
                    replaced.append(created)
                    aborted = True
                    aborted_closed = True
                    chosen = created
                elif (
                    cur_cfg is None
                    or not cur_cfg.enabled
                    or cur_gen != expected_gen
                    or cur_cred_gen != target_cred_gen
                    or self._server_latest_digest.get(cfg.server_id) != auth_digest
                ):
                    created.retired = True
                    replaced.append(created)
                    aborted = True
                    chosen = created
                else:
                    prev_same = self._pool.get(pool_key)
                    if (
                        prev_same is not None
                        and not prev_same.retired
                        and prev_same.is_alive()
                        and prev_same.config_gen == expected_gen
                        and prev_same.cred_gen == target_cred_gen
                    ):
                        prev_same.last_used_at = time.monotonic()
                        if lease:
                            prev_same.active_leases += 1
                        self._pool_hits += 1
                        chosen = prev_same
                        created.retired = True
                        replaced.append(created)
                    else:
                        old_entries = self._pop_server_connections_locked(cfg.server_id)
                        for oe in old_entries:
                            oe.retired = True
                        replaced.extend(old_entries)
                        if lease:
                            created.active_leases += 1
                        self._pool[pool_key] = created
                        self._pool_misses += 1
                        self._refresh_finalizer_locked()
                        chosen = created
            _close_pool_entries(replaced)
            if aborted_closed:
                raise McpHubError("MCP connector hub closed during handshake; new connection rejected and closed")
            if aborted:
                raise McpHubError(f"MCP server {cfg.server_id!r} changed or disabled during handshake; stale connection closed")
            return chosen

    def _release_pooled_connection(self, entry: _PooledMcpConnection, *, failed: bool = False) -> None:
        key = (entry.server_id, entry.auth_digest)
        should_close = False
        with self._lock:
            entry.active_leases = max(0, entry.active_leases - 1)
            entry.last_used_at = time.monotonic()
            still_pooled = self._pool.get(key) is entry
            if failed or self._closed or entry.retired or not still_pooled:
                entry.retired = True
                if still_pooled:
                    self._pool.pop(key, None)
                    self._pool_evictions += 1
                    self._refresh_finalizer_locked()
                if entry.active_leases == 0:
                    should_close = True
        if should_close:
            entry.close()

    def _discard_connection(self, entry: _PooledMcpConnection) -> None:
        key = (entry.server_id, entry.auth_digest)
        with self._lock:
            entry.retired = True
            if self._pool.get(key) is entry:
                self._pool.pop(key, None)
                self._pool_evictions += 1
                self._refresh_finalizer_locked()
        entry.close()

    def probe_server(self, server_id: str) -> dict[str, Any]:
        """Connect, run `initialize` + `tools/list`, cache scrubbed schemas, and reject stale write-back."""
        cid = _validate_slug(server_id, label="server_id")
        with self._lock:
            if self._closed:
                raise McpHubError("MCP connector hub is closed")
            cfg = self._servers.get(cid)
            if cfg is None:
                raise McpHubError(f"unknown MCP server {cid!r}")
            gen = self._server_gen.get(cid, 0)
        now = utc_now()
        pooled_entry: _PooledMcpConnection | None = None
        probe_failed = False
        try:
            if cfg.enabled:
                pooled_entry = self._acquire_pooled_connection(cfg, expected_gen=gen, lease=True)
                with pooled_entry.lock:
                    with self._lock:
                        cur_cfg = self._servers.get(cid)
                        cur_gen = self._server_gen.get(cid, 0)
                        cur_cred_gen = self._server_cred_gen.get(cid, 0)
                        if (
                            self._closed
                            or pooled_entry.retired
                            or cur_cfg is None
                            or not cur_cfg.enabled
                            or cur_gen != gen
                            or cur_cred_gen != pooled_entry.cred_gen
                            or self._pool.get((cid, pooled_entry.auth_digest)) is not pooled_entry
                        ):
                            raise McpHubError(f"MCP server {cid!r} changed or evicted during probe")
                    live_h, live_e = self._resolve_server_auth(cur_cfg)
                    if self._compute_auth_digest(cur_cfg, live_h, live_e) != pooled_entry.auth_digest:
                        raise McpHubError(f"MCP server {cid!r} credentials rotated before probe")
                    raw_tools = pooled_entry.client.list_tools()
                    pooled_entry.last_used_at = time.monotonic()
            else:
                with self._open_client(cfg) as client:
                    raw_tools = client.list_tools()
            scrubbed_tools: list[dict[str, Any]] = []
            for t in raw_tools[:100]:
                if isinstance(t, dict):
                    item = self._scrub_tool_entry(t)
                    if item is not None:
                        scrubbed_tools.append(item)
            cached = tuple(scrubbed_tools)
            with self._lock:
                cur_cfg = self._servers.get(cid)
                if cur_cfg is None or self._server_gen.get(cid, 0) != gen:
                    raise McpHubError(f"MCP server {cid!r} changed during probe; stale probe result discarded")
                updated = replace(cur_cfg, cached_tools=cached, last_probed_at=now, last_error="")
                self._servers[cid] = updated
                self._save_servers_locked()
            return {"ok": True, "server": self._describe_server_scrubbed(updated)}
        except (McpError, McpHubError, ConnectorError, BrokenPipeError, EOFError, TimeoutError, OSError, ValueError) as err:
            probe_failed = True
            if pooled_entry is None:
                self._evict_server(cid)
            err_msg = self.connectors.scrub_text(redact_text(str(err)))[:300]
            with self._lock:
                cur_cfg = self._servers.get(cid)
                if cur_cfg is not None and self._server_gen.get(cid, 0) == gen and not self._closed:
                    updated = replace(cur_cfg, last_probed_at=now, last_error=err_msg)
                    self._servers[cid] = updated
                    with suppress(SecretInPayload):
                        self._save_servers_locked()
                    server_desc = self._describe_server_scrubbed(updated)
                else:
                    server_desc = self._describe_server_scrubbed(cur_cfg) if cur_cfg is not None else self._describe_server_scrubbed(cfg)
            return {"ok": False, "error": err_msg, "server": server_desc}
        finally:
            if pooled_entry is not None:
                self._release_pooled_connection(pooled_entry, failed=probe_failed)

    def call_server_tool(
        self,
        server_id: str,
        remote_tool_name: str,
        arguments: dict[str, Any],
        *,
        expected_risk: ActionRiskLevel | None = None,
        expected_tainted: bool | None = None,
        expected_endpoint: tuple[Any, ...] | None = None,
    ) -> ToolResult:
        """Execute one MCP tool call over the persistent `(server_id, auth_digest)` pool with generation binding, scrubbing & taint."""
        cid = _validate_slug(server_id, label="server_id")
        local_name = f"mcp.{cid}.{remote_tool_name}"
        with self._lock:
            if self._closed:
                return ToolResult(
                    call_id="",
                    tool_name=local_name,
                    ok=False,
                    error="MCP connector hub is closed",
                    tainted=True,
                )
            cfg = self._servers.get(cid)
            gen = self._server_gen.get(cid, 0)
        if cfg is None or not cfg.enabled:
            self._evict_server(cid)
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=f"MCP server {cid!r} is disabled or missing",
                tainted=True,
            )
        if expected_risk is not None and cfg.risk_for_tool(remote_tool_name) is not expected_risk:
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=f"MCP tool {local_name!r} risk policy changed after preflight; dispatch refused",
                tainted=True,
            )
        if expected_tainted is not None and bool(cfg.tainted_output) != bool(expected_tainted):
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=f"MCP tool {local_name!r} taint policy changed after preflight; dispatch refused",
                tainted=True,
            )
        if expected_endpoint is not None and _server_endpoint_signature(cfg) != expected_endpoint:
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=f"MCP server {cid!r} endpoint configuration changed after registration; dispatch refused",
                tainted=True,
            )

        entry: _PooledMcpConnection | None = None
        call_failed = False
        try:
            entry = self._acquire_pooled_connection(cfg, expected_gen=gen, lease=True)
            with entry.lock:
                with self._lock:
                    cur_cfg = self._servers.get(cid)
                    cur_gen = self._server_gen.get(cid, 0)
                    cur_cred_gen = self._server_cred_gen.get(cid, 0)
                    still_pooled = self._pool.get((cid, entry.auth_digest)) is entry
                    if (
                        self._closed
                        or entry.retired
                        or cur_cfg is None
                        or not cur_cfg.enabled
                        or cur_gen != gen
                        or cur_cred_gen != entry.cred_gen
                        or not still_pooled
                    ):
                        raise McpHubError(f"MCP server {cid!r} changed or evicted before dispatch")
                live_h, live_e = self._resolve_server_auth(cur_cfg)
                if self._compute_auth_digest(cur_cfg, live_h, live_e) != entry.auth_digest:
                    raise McpHubError(f"MCP server {cid!r} credentials rotated before dispatch")
                resp = entry.client.call_tool(remote_tool_name, arguments)
                entry.last_used_at = time.monotonic()
            is_error = bool(resp.get("isError", False))
            raw_text = _format_mcp_content(resp)
            safe_text = self.connectors.scrub_text(redact_text(raw_text))
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=not is_error,
                output="" if is_error else safe_text,
                error=safe_text if is_error else "",
                tainted=cfg.tainted_output,
            )
        except (McpError, McpHubError, ConnectorError, BrokenPipeError, EOFError, TimeoutError, OSError) as err:
            call_failed = True
            if entry is None:
                self._evict_server(cid)
            safe_err = self.connectors.scrub_text(redact_text(str(err)))[:500]
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=safe_err,
                tainted=True if expected_tainted is None else bool(expected_tainted or cfg.tainted_output),
            )
        finally:
            if entry is not None:
                self._release_pooled_connection(entry, failed=call_failed)

    def enabled_tool_names(self) -> tuple[str, ...]:
        """Return all `mcp.<server>.<tool>` names currently available from enabled servers."""
        names: list[str] = []
        with self._lock:
            servers = [self._servers[k] for k in sorted(self._servers) if self._servers[k].enabled]
        for cfg in servers:
            for raw_t in cfg.cached_tools:
                rname = str(raw_t.get("name") or "").strip()
                if rname:
                    names.append(f"mcp.{cfg.server_id}.{rname}")
        return tuple(names)

    def register_enabled_tools(
        self,
        registry: ToolRegistry,
        *,
        allowed_tools: Sequence[str] | None = None,
    ) -> list[str]:
        """Register cached tools from enabled MCP servers bound to their preflight risk/endpoint snapshot."""
        with self._lock:
            servers = [self._servers[k] for k in sorted(self._servers) if self._servers[k].enabled]
        registered: list[str] = []
        for cfg in servers:
            endpoint_sig = _server_endpoint_signature(cfg)
            for raw_t in cfg.cached_tools:
                rname = str(raw_t.get("name") or "").strip()
                if not rname:
                    continue
                local_name = f"mcp.{cfg.server_id}.{rname}"
                if not _mcp_tool_matches_allowlist(local_name, allowed_tools):
                    continue
                risk_level = cfg.risk_for_tool(rname)
                tainted_out = bool(cfg.tainted_output)
                schema = raw_t.get("inputSchema")
                spec = ToolSpec(
                    name=local_name,
                    description=self.connectors.scrub_text(
                        redact_text(str(raw_t.get("description") or f"MCP tool {rname} on {cfg.name}"))
                    ),
                    risk_level=risk_level,
                    input_schema=self.connectors.scrub_payload(schema) if isinstance(schema, dict) else {"type": "object"},
                    produces_tainted_output=tainted_out,
                    requires_network=False,
                )

                def _handler(
                    arguments: dict[str, Any],
                    *,
                    _sid: str = cfg.server_id,
                    _remote: str = rname,
                    _risk: ActionRiskLevel = risk_level,
                    _tainted: bool = tainted_out,
                    _ep: tuple[Any, ...] = endpoint_sig,
                ) -> ToolResult:
                    return self.call_server_tool(
                        _sid,
                        _remote,
                        arguments,
                        expected_risk=_risk,
                        expected_tainted=_tainted,
                        expected_endpoint=_ep,
                    )

                registry.register(spec, _handler, replace_existing=True)
                registered.append(local_name)
        return registered
