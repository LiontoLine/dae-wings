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

import json
import os
import re
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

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
from daedalus.infrastructure.redact import redact_text, register_secret_value
from daedalus.security.connectors import ConnectorError, ConnectorSpec, ConnectorVault

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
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
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.connectors = connectors
        self._layered_env = layered_env
        self._dns_resolver = dns_resolver
        self._transport_factory = transport_factory
        self._service_dir = self.workspace_root / ".service"
        self._connectors_path = self._service_dir / "connectors.json"
        self._mcp_path = self._service_dir / "mcp_servers.json"
        self._lock = threading.RLock()
        self._connector_meta: dict[str, dict[str, Any]] = {}
        self._servers: dict[str, McpServerConfig] = {}
        self._load_all()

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
        clean_header = str(header_name or "Authorization").strip()[:64] or "Authorization"
        clean_prefix = str(header_prefix if header_prefix is not None else "Bearer ")[:32]
        raw_secret = str(secret_value or "").strip()

        keychain = self.connectors._keychain
        keychain_supported = bool(getattr(keychain, "supported", False))
        existing = self.connectors.get(cid)
        kc_account = existing.keychain_account if existing is not None else ""

        if raw_secret:
            register_secret_value(raw_secret)
            if persist_secret:
                if not keychain_supported:
                    raise ConnectorError(
                        "当前系统钥匙串不可用，拒绝将凭据明文落盘；请改用环境变量（secret_env）或取消勾选持久保存以仅保存在当前内存会话中。"
                    )
                kc_account = f"conn:{cid}"
                try:
                    with suppress(SecureCredentialError):
                        keychain.delete(kc_account)
                    keychain.put(kc_account, raw_secret)
                except SecureCredentialError as err:
                    raise ConnectorError(f"写入系统钥匙串失败（未明文落盘）：{err}") from err
                if self._layered_env is not None and clean_env:
                    self._layered_env.clear_ephemeral(clean_env)
            else:
                if not clean_env:
                    clean_env = f"DAEDALUS_CONN_{cid.upper().replace('-', '_')}_TOKEN"
                if self._layered_env is None:
                    raise ConnectorError("ephemeral connector memory storage is unavailable")
                self._layered_env.set_ephemeral(clean_env, raw_secret)
        elif not clean_env and not kc_account:
            if keychain_supported:
                kc_account = f"conn:{cid}"
            else:
                clean_env = f"DAEDALUS_CONN_{cid.upper().replace('-', '_')}_TOKEN"

        spec = ConnectorSpec(
            connector_id=cid,
            allowed_tools=clean_tools,
            allowed_domains=clean_domains,
            secret_env=clean_env,
            keychain_account=kc_account,
            header_name=clean_header,
            header_prefix=clean_prefix,
        )
        with self._lock:
            self.connectors.register(spec)
            self._connector_meta[cid] = {
                "name": str(name or cid).strip()[:80] or cid,
                "description": str(description or "").strip()[:240],
                "updated_at": utc_now(),
            }
            self._save_connectors_locked()

        return next(item for item in self.list_connectors() if item["connector_id"] == cid)

    def delete_connector(self, connector_id: str) -> bool:
        cid = _validate_slug(connector_id, label="connector_id")
        with self._lock:
            spec = self.connectors.get(cid)
            if spec is None and cid not in self._connector_meta:
                return False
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
            return True

    # ---------------------------------------------------------- MCP server registry API
    def list_servers(self) -> list[dict[str, Any]]:
        with self._lock:
            items = [self._servers[k].describe() for k in sorted(self._servers)]
        return items

    def get_server(self, server_id: str) -> McpServerConfig | None:
        clean = str(server_id or "").strip().lower()
        with self._lock:
            return self._servers.get(clean)

    def upsert_server(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = McpServerConfig.from_dict(payload)
        if cfg.connector_id and self.connectors.get(cfg.connector_id) is None:
            raise McpHubError(f"bound connector {cfg.connector_id!r} does not exist; create it in Connector Vault first")
        with self._lock:
            prev = self._servers.get(cfg.server_id)
            if prev is not None and not cfg.cached_tools and prev.transport == cfg.transport and prev.command == cfg.command and prev.url == cfg.url:
                cfg = replace(cfg, cached_tools=prev.cached_tools, last_probed_at=prev.last_probed_at, last_error=prev.last_error)
            self._servers[cfg.server_id] = cfg
            self._save_servers_locked()
        return cfg.describe()

    def toggle_server(self, server_id: str, enabled: bool) -> dict[str, Any]:
        cid = _validate_slug(server_id, label="server_id")
        with self._lock:
            prev = self._servers.get(cid)
            if prev is None:
                raise McpHubError(f"unknown MCP server {cid!r}")
            updated = replace(prev, enabled=bool(enabled))
            self._servers[cid] = updated
            self._save_servers_locked()
        return updated.describe()

    def delete_server(self, server_id: str) -> bool:
        cid = _validate_slug(server_id, label="server_id")
        with self._lock:
            if cid not in self._servers:
                return False
            self._servers.pop(cid, None)
            self._save_servers_locked()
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

    def _open_client(self, cfg: McpServerConfig) -> McpClient:
        headers, env_extra = self._resolve_server_auth(cfg)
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
        return McpClient(transport=transport)

    def probe_server(self, server_id: str) -> dict[str, Any]:
        """Connect, run `initialize` + `tools/list`, cache schemas, and return scrubbed status."""
        cid = _validate_slug(server_id, label="server_id")
        cfg = self.get_server(cid)
        if cfg is None:
            raise McpHubError(f"unknown MCP server {cid!r}")
        now = utc_now()
        try:
            with self._open_client(cfg) as client:
                raw_tools = client.list_tools()
            cached = tuple(
                {
                    "name": str(t["name"]).strip(),
                    "description": self.connectors.scrub_text(str(t.get("description") or ""))[:400],
                    "inputSchema": t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {"type": "object"},
                }
                for t in raw_tools[:100]
                if isinstance(t, dict) and str(t.get("name") or "").strip()
            )
            updated = replace(cfg, cached_tools=cached, last_probed_at=now, last_error="")
            with self._lock:
                self._servers[cid] = updated
                self._save_servers_locked()
            return {"ok": True, "server": updated.describe()}
        except (McpError, ConnectorError, OSError) as err:
            err_msg = self.connectors.scrub_text(redact_text(str(err)))[:300]
            updated = replace(cfg, last_probed_at=now, last_error=err_msg)
            with self._lock:
                self._servers[cid] = updated
                self._save_servers_locked()
            return {"ok": False, "error": err_msg, "server": updated.describe()}

    def call_server_tool(self, server_id: str, remote_tool_name: str, arguments: dict[str, Any]) -> ToolResult:
        """Execute one MCP tool call with ConnectorVault scrubbing and sticky taint preservation."""
        cid = _validate_slug(server_id, label="server_id")
        cfg = self.get_server(cid)
        local_name = f"mcp.{cid}.{remote_tool_name}"
        if cfg is None or not cfg.enabled:
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=f"MCP server {cid!r} is disabled or missing",
                tainted=True,
            )
        try:
            with self._open_client(cfg) as client:
                resp = client.call_tool(remote_tool_name, arguments)
            is_error = bool(resp.get("isError", False))
            raw_text = _format_mcp_content(resp)
            safe_text = self.connectors.scrub_text(raw_text)
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=not is_error,
                output="" if is_error else safe_text,
                error=safe_text if is_error else "",
                tainted=cfg.tainted_output,
            )
        except (McpError, ConnectorError, OSError) as err:
            safe_err = self.connectors.scrub_text(redact_text(str(err)))[:500]
            return ToolResult(
                call_id="",
                tool_name=local_name,
                ok=False,
                error=safe_err,
                tainted=cfg.tainted_output,
            )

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

    def register_enabled_tools(self, registry: ToolRegistry) -> list[str]:
        """Register cached tools from all enabled MCP servers into a mission's `ToolRegistry`."""
        with self._lock:
            servers = [self._servers[k] for k in sorted(self._servers) if self._servers[k].enabled]
        registered: list[str] = []
        for cfg in servers:
            for raw_t in cfg.cached_tools:
                rname = str(raw_t.get("name") or "").strip()
                if not rname:
                    continue
                local_name = f"mcp.{cfg.server_id}.{rname}"
                schema = raw_t.get("inputSchema")
                spec = ToolSpec(
                    name=local_name,
                    description=str(raw_t.get("description") or f"MCP tool {rname} on {cfg.name}"),
                    risk_level=cfg.risk_for_tool(rname),
                    input_schema=schema if isinstance(schema, dict) else {"type": "object"},
                    produces_tainted_output=cfg.tainted_output,
                    requires_network=False,
                )

                def _handler(
                    arguments: dict[str, Any],
                    *,
                    _sid: str = cfg.server_id,
                    _remote: str = rname,
                ) -> ToolResult:
                    return self.call_server_tool(_sid, _remote, arguments)

                registry.register(spec, _handler, replace_existing=True)
                registered.append(local_name)
        return registered
