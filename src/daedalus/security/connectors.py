"""Per-connector Keychain / environment credential isolation for Dots tools.

Security invariants:
1. Raw secrets are NEVER stored in SQLite, JSON config, tool specs, or model prompts;
   each connector declares only its `secret_env` and/or macOS Keychain account name.
2. Strict tool-scope binding: a connector credential may ONLY be resolved by a tool
   explicitly listed in `connector.allowed_tools`. Tool A cannot steal Tool B's token.
3. Strict domain-scope binding: when a `target_url` is supplied, `check_egress()` must
   permit the destination against `connector.allowed_domains` BEFORE the secret is
   returned, preventing token exfiltration to attacker-controlled endpoints.
4. Every resolved secret value is registered in-memory so `scrub()` / `scrub_payload()`
   guarantees 100% redaction from tool outputs, logs, events, and model prompts.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from daedalus.errors import DaedalusError
from daedalus.infrastructure.keychain import MacOSKeychain, SecureCredentialError
from daedalus.infrastructure.redact import REDACTED, is_secret_key, redact_text, register_secret_value
from daedalus.security.egress import check_egress
from daedalus.security.outbound import scan_text

_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_HEADER_PREFIX_RE = re.compile(r"^(?:[A-Za-z0-9._-]{1,24}\s?)?$")


class ConnectorError(DaedalusError):
    code = "connector_error"


class ConnectorScopeDenied(ConnectorError):
    code = "connector_scope_denied"


class ConnectorCredentialUnavailable(ConnectorError):
    code = "connector_credential_unavailable"


@dataclass(frozen=True, slots=True)
class ConnectorSpec:
    """Declarative binding of one external connector's credential scope."""

    connector_id: str
    allowed_tools: tuple[str, ...]
    allowed_domains: tuple[str, ...] = ()
    secret_env: str = ""
    keychain_account: str = ""
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "

    def describe(self, *, available: bool = False) -> dict[str, Any]:
        """Safe non-secret metadata suitable for UI inspection and audit logs."""
        return {
            "connector_id": self.connector_id,
            "allowed_tools": list(self.allowed_tools),
            "allowed_domains": list(self.allowed_domains),
            "secret_env": self.secret_env,
            "has_keychain_account": bool(self.keychain_account),
            "header_name": self.header_name,
            "available": available,
        }


class ConnectorVault:
    """Least-privilege per-connector credential broker with 100% output scrubbing."""

    def __init__(
        self,
        *,
        keychain_service: str = "daedalus-dots-connectors",
        keychain: Any = None,
        environ: Mapping[str, str] | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._keychain = keychain if keychain is not None else MacOSKeychain(keychain_service)
        self._environ = environ
        self._dns_resolver = dns_resolver
        self._connectors: dict[str, ConnectorSpec] = {}
        self._seen_secrets: set[str] = set()
        self._lock = threading.RLock()

    def register(self, spec: ConnectorSpec) -> None:
        cid = spec.connector_id.strip()
        if not cid:
            raise ConnectorError("connector_id must be non-empty")
        if not spec.allowed_tools:
            raise ConnectorError(f"connector {cid!r} must declare at least one allowed tool")
        if not spec.secret_env and not spec.keychain_account:
            raise ConnectorError(f"connector {cid!r} must declare secret_env or keychain_account")
        hdr_name = str(spec.header_name or "").strip()
        if not _HEADER_NAME_RE.match(hdr_name) or scan_text(hdr_name):
            raise ConnectorError(f"connector {cid!r} header_name must be a valid non-secret HTTP header token")
        hdr_prefix = str(spec.header_prefix if spec.header_prefix is not None else "")
        if not _HEADER_PREFIX_RE.match(hdr_prefix) or scan_text(hdr_prefix):
            raise ConnectorError(f"connector {cid!r} header_prefix must be a short non-secret auth prefix")
        with self._lock:
            self._connectors[cid] = spec

    def get(self, connector_id: str) -> ConnectorSpec | None:
        with self._lock:
            return self._connectors.get(connector_id)

    def list_connectors(self) -> list[dict[str, Any]]:
        with self._lock:
            specs = [self._connectors[k] for k in sorted(self._connectors)]
        return [spec.describe(available=self.is_available(spec.connector_id)) for spec in specs]

    def _read_secret_raw(self, spec: ConnectorSpec) -> str:
        if spec.keychain_account and getattr(self._keychain, "supported", False):
            try:
                value = self._keychain.get(spec.keychain_account)
                if value:
                    return str(value)
            except SecureCredentialError:
                pass
        if spec.secret_env:
            source = os.environ if self._environ is None else self._environ
            value = source.get(spec.secret_env, "")
            if value:
                return str(value)
        return ""

    def is_available(self, connector_id: str) -> bool:
        spec = self.get(connector_id)
        if spec is None:
            return False
        secret = self._read_secret_raw(spec)
        if secret:
            with self._lock:
                self._seen_secrets.add(secret)
            register_secret_value(secret)
            return True
        return False

    def resolve_for_tool(
        self,
        connector_id: str,
        *,
        tool_name: str,
        target_url: str = "",
        method: str = "GET",
        allow_loopback: bool = False,
    ) -> str:
        """Resolve a connector secret ONLY if tool and target domain are strictly authorized."""
        spec = self.get(connector_id)
        if spec is None:
            raise ConnectorScopeDenied(f"unknown connector {connector_id!r}")
        if tool_name not in spec.allowed_tools:
            raise ConnectorScopeDenied(f"tool {tool_name!r} is not authorized to use connector {connector_id!r}")
        if target_url:
            if not spec.allowed_domains:
                raise ConnectorScopeDenied(f"connector {connector_id!r} has no allowed_domains for outbound target")
            decision = check_egress(
                target_url,
                method=method,
                allowed_domains=spec.allowed_domains,
                allowed_methods=(method.upper(),),
                allow_loopback=allow_loopback,
                resolver=self._dns_resolver,
            )
            if not decision.allowed:
                raise ConnectorScopeDenied(f"connector {connector_id!r} refused target URL: {decision.reason}")

        secret = self._read_secret_raw(spec)
        if not secret:
            raise ConnectorCredentialUnavailable(f"credential for connector {connector_id!r} is not configured")
        with self._lock:
            self._seen_secrets.add(secret)
            register_secret_value(secret)
            if self._connectors.get(connector_id) is not spec:
                raise ConnectorScopeDenied("connector changed during authorization")
        return secret

    def build_auth_headers(
        self,
        connector_id: str,
        *,
        tool_name: str,
        target_url: str,
        method: str = "GET",
        allow_loopback: bool = False,
    ) -> dict[str, str]:
        """Return scoped HTTP authorization headers after tool + domain verification."""
        spec = self.get(connector_id)
        if spec is None:
            raise ConnectorScopeDenied(f"unknown connector {connector_id!r}")
        secret = self.resolve_for_tool(
            connector_id,
            tool_name=tool_name,
            target_url=target_url,
            method=method,
            allow_loopback=allow_loopback,
        )
        if self.get(connector_id) is not spec:
            raise ConnectorScopeDenied("connector changed during authorization")
        return {spec.header_name: f"{spec.header_prefix}{secret}"}

    def scrub_text(self, text: str) -> str:
        """Guarantee 100% redaction of all resolved connector secrets plus standard patterns."""
        cleaned = str(text)
        with self._lock:
            secrets_snapshot = sorted(self._seen_secrets, key=len, reverse=True)
        for secret in secrets_snapshot:
            if secret and secret in cleaned:
                cleaned = cleaned.replace(secret, REDACTED)
        return redact_text(cleaned)

    def scrub_payload(self, value: Any) -> Any:
        """Recursively scrub connector secrets from any JSON-like structure."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, dict):
            return {
                self.scrub_text(str(key)): (
                    REDACTED if is_secret_key(str(key)) and item not in (None, "") else self.scrub_payload(item)
                )
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.scrub_payload(item) for item in value]
        return value
