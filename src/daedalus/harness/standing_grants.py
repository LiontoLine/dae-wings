"""StandingGrant progressive trust contract (P2-REQ-06 / Spec v2 Appendix A.5).

Security invariants:
1. Permanently forbidden tools (`safe_shell`, `shell`, `files_delete`, `fs_delete`,
   `coding_repo`, `browser_interact`, `*`, and any L3 `PRIVILEGED_IRREVERSIBLE` tool)
   can never be issued or evaluated as a StandingGrant.
2. Fail-closed HMAC signing: empty/missing signing secret refuses both `issue()` and
   `evaluate()`. No unsigned grant is ever trusted.
3. Read-only `evaluate()` never decrements `used_count` during policy preview; atomic
   `consume()` runs only when an approved dispatch commits.
4. Any tainted session (`session_tainted=True`) bypasses all grants immediately, and
   `tripwire_on_taint(mission_id=...)` revokes both mission-scoped AND global
   (`mission_id == ''`) ACTIVE grants.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from daedalus.domain.canonical import canonical_json
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import ActionRiskLevel, ToolCall, ToolSpec
from daedalus.infrastructure.redact import redact_text
from daedalus.infrastructure.store.event_store import EventStore

DOMAIN_PREFIX = "daedalus.standing-grant.v1:"

FORBIDDEN_GRANT_TOOLS: frozenset[str] = frozenset(
    {
        "safe_shell",
        "shell",
        "files_delete",
        "fs_delete",
        "coding_repo",
        "browser_interact",
        "*",
    }
)


class StandingGrantError(DaedalusError, ValueError):
    code = "standing_grant_error"


class StandingGrantStatus(StrEnum):
    ACTIVE = "ACTIVE"
    EXHAUSTED = "EXHAUSTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    FENCED_RESTORE = "FENCED_RESTORE"


def is_tool_permanently_forbidden(tool_name: str, risk_level: ActionRiskLevel | str) -> bool:
    """True if `tool_name` or `risk_level` is permanently ineligible for StandingGrant."""
    clean_name = str(tool_name or "").strip().lower()
    if not clean_name or "*" in clean_name or clean_name in FORBIDDEN_GRANT_TOOLS:
        return True
    raw_risk = risk_level.value if isinstance(risk_level, ActionRiskLevel) else str(risk_level or "").strip().lower()
    return raw_risk == ActionRiskLevel.PRIVILEGED_IRREVERSIBLE.value


def _parse_iso_utc(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _signed_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    arg_scope = payload.get("arg_scope")
    if isinstance(arg_scope, str):
        try:
            arg_scope = json.loads(arg_scope)
        except ValueError:
            arg_scope = {}
    return {
        "grant_id": str(payload.get("grant_id", "")),
        "mission_id": str(payload.get("mission_id", "")),
        "tool_name": str(payload.get("tool_name", "")),
        "arg_scope": dict(arg_scope) if isinstance(arg_scope, Mapping) else {},
        "max_uses": int(payload.get("max_uses", 0)),
        "expires_at": str(payload.get("expires_at", "")),
        "issued_by": str(payload.get("issued_by", "")),
    }


def compute_standing_grant_signature(secret: str, payload: Mapping[str, Any]) -> str:
    """Compute domain-separated HMAC-SHA256 hex signature; fail closed on empty secret."""
    clean_secret = str(secret or "")
    if not clean_secret.strip():
        raise ValueError("standing_grant_signing_secret_required")
    message = (DOMAIN_PREFIX + canonical_json(_signed_fields(payload))).encode("utf-8")
    return hmac.new(clean_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class StandingGrant:
    grant_id: str
    mission_id: str
    tool_name: str
    arg_scope: dict[str, Any]
    max_uses: int
    used_count: int
    expires_at: str
    status: StandingGrantStatus
    issued_by: str
    signature: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "mission_id": self.mission_id,
            "tool_name": self.tool_name,
            "arg_scope": dict(self.arg_scope),
            "max_uses": self.max_uses,
            "used_count": self.used_count,
            "expires_at": self.expires_at,
            "status": self.status.value,
            "issued_by": self.issued_by,
            "signature": self.signature,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> StandingGrant:
        data = dict(row)
        raw_scope = data.get("arg_scope") or "{}"
        if isinstance(raw_scope, str):
            try:
                scope = json.loads(raw_scope)
            except ValueError:
                scope = {}
        elif isinstance(raw_scope, Mapping):
            scope = dict(raw_scope)
        else:
            scope = {}
        if not isinstance(scope, dict):
            scope = {}
        return cls(
            grant_id=str(data["grant_id"]),
            mission_id=str(data.get("mission_id") or ""),
            tool_name=str(data["tool_name"]),
            arg_scope=scope,
            max_uses=int(data.get("max_uses") or 0),
            used_count=int(data.get("used_count") or 0),
            expires_at=str(data.get("expires_at") or ""),
            status=StandingGrantStatus(str(data["status"])),
            issued_by=str(data.get("issued_by") or ""),
            signature=str(data.get("signature") or ""),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


def _arg_matches_scope(arguments: Mapping[str, Any], arg_scope: Mapping[str, Any]) -> bool:
    """Strict allowlist/constraint match for StandingGrant `arg_scope`."""
    if not arg_scope:
        return True
    for key, constraint in arg_scope.items():
        if key == "allowed_keys":
            allowed = {str(k) for k in (constraint or ())}
            if any(str(arg_k) not in allowed for arg_k in arguments):
                return False
            continue
        if key not in arguments:
            return False
        actual = arguments.get(key)
        if isinstance(constraint, (list, tuple, set, frozenset)):
            if actual not in constraint:
                return False
        elif isinstance(constraint, dict):
            known_ops = {"equals", "prefix", "in", "max"}
            if not constraint or not (set(constraint.keys()) <= known_ops):
                if actual != constraint:
                    return False
                continue
            if "equals" in constraint and actual != constraint["equals"]:
                return False
            if "prefix" in constraint and (not isinstance(actual, str) or not actual.startswith(str(constraint["prefix"]))):
                return False
            if "in" in constraint and actual not in constraint["in"]:
                return False
            if "max" in constraint:
                if isinstance(actual, bool):
                    return False
                try:
                    if float(actual) > float(constraint["max"]):  # type: ignore[arg-type]
                        return False
                except (TypeError, ValueError):
                    return False
        else:
            if actual != constraint:
                return False
    return True


class StandingGrantStore:
    """SQLite-backed StandingGrant repository enforcing mandatory HMAC signing."""

    def __init__(self, store: EventStore, *, signing_secret: str | Callable[[], str]) -> None:
        self.store = store
        self._signing_secret = signing_secret

    def _resolve_secret(self) -> str:
        secret = self._signing_secret() if callable(self._signing_secret) else self._signing_secret
        return str(secret or "")

    def _require_secret(self) -> str:
        secret = self._resolve_secret()
        if not secret.strip():
            raise StandingGrantError("standing_grant_signing_secret_required")
        return secret

    def verify_signature(self, grant: StandingGrant) -> bool:
        secret = self._resolve_secret()
        if not secret.strip() or not grant.signature:
            return False
        try:
            expected = compute_standing_grant_signature(secret, grant.to_dict())
        except ValueError:
            return False
        return hmac.compare_digest(expected, grant.signature)

    def issue(
        self,
        *,
        tool_name: str,
        risk_level: ActionRiskLevel | str,
        issued_by: str,
        max_uses: int,
        expires_at: str,
        mission_id: str = "",
        arg_scope: dict[str, Any] | None = None,
    ) -> StandingGrant:
        secret = self._require_secret()
        clean_tool = str(tool_name or "").strip()
        if is_tool_permanently_forbidden(clean_tool, risk_level):
            raise StandingGrantError(f"tool {clean_tool!r} (risk={risk_level}) is permanently forbidden from StandingGrant")
        clean_issuer = str(issued_by or "").strip()
        if not clean_issuer:
            raise StandingGrantError("issued_by is required")
        if isinstance(max_uses, bool):
            raise StandingGrantError("max_uses must be an integer >= 1")
        try:
            uses = int(max_uses)
        except (TypeError, ValueError) as err:
            raise StandingGrantError("max_uses must be an integer >= 1") from err
        if uses < 1:
            raise StandingGrantError("max_uses must be >= 1")
        exp_dt = _parse_iso_utc(expires_at)
        if exp_dt is None or exp_dt <= datetime.now(UTC):
            raise StandingGrantError("expires_at must be a valid future ISO-8601 timestamp")

        clean_mid = str(mission_id or "").strip()
        scope = dict(arg_scope or {})
        grant_id = new_id("sgrant")
        now = utc_now()
        exp_norm = exp_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
        payload = {
            "grant_id": grant_id,
            "mission_id": clean_mid,
            "tool_name": clean_tool,
            "arg_scope": scope,
            "max_uses": uses,
            "expires_at": exp_norm,
            "issued_by": clean_issuer,
        }
        signature = compute_standing_grant_signature(secret, payload)
        with self.store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO standing_grants (
                    grant_id, mission_id, tool_name, arg_scope, max_uses, used_count,
                    expires_at, status, issued_by, signature, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    grant_id,
                    clean_mid,
                    clean_tool,
                    canonical_json(scope),
                    uses,
                    exp_norm,
                    StandingGrantStatus.ACTIVE.value,
                    clean_issuer,
                    signature,
                    now,
                    now,
                ),
            )
            self.store.append_in_transaction(
                aggregate_id=f"standing_grant:{grant_id}",
                execution_id=clean_mid or grant_id,
                event_type="AuditNote",
                actor=clean_issuer,
                payload={
                    "kind": "standing_grant_issued",
                    "grant_id": grant_id,
                    "mission_id": clean_mid,
                    "tool_name": clean_tool,
                    "max_uses": uses,
                    "expires_at": exp_norm,
                },
            )
            row = connection.execute("SELECT * FROM standing_grants WHERE grant_id = ?", (grant_id,)).fetchone()
            return StandingGrant.from_row(row)

    def get(self, grant_id: str) -> StandingGrant | None:
        row = self.store.connection.execute(
            "SELECT * FROM standing_grants WHERE grant_id = ?",
            (str(grant_id or ""),),
        ).fetchone()
        return StandingGrant.from_row(row) if row is not None else None

    def list_grants(self, *, mission_id: str = "", status: str = "") -> list[StandingGrant]:
        clauses: list[str] = []
        params: list[Any] = []
        clean_mid = str(mission_id or "").strip()
        clean_status = str(status or "").strip().upper()
        if clean_mid:
            clauses.append("(mission_id = ? OR mission_id = '')")
            params.append(clean_mid)
        if clean_status:
            clauses.append("status = ?")
            params.append(clean_status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.connection.execute(
            f"SELECT * FROM standing_grants {where} ORDER BY created_at DESC",
            params,
        ).fetchall()
        return [StandingGrant.from_row(r) for r in rows]

    def revoke(self, grant_id: str, *, actor: str, reason: str = "operator_revoked") -> StandingGrant:
        safe_reason = redact_text(str(reason or "operator_revoked"))[:300]
        now = utc_now()
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM standing_grants WHERE grant_id = ?", (grant_id,)).fetchone()
            if row is None:
                raise StandingGrantError(f"unknown standing grant: {grant_id}")
            current = StandingGrant.from_row(row)
            if current.status is not StandingGrantStatus.REVOKED:
                connection.execute(
                    "UPDATE standing_grants SET status = ?, updated_at = ? WHERE grant_id = ?",
                    (StandingGrantStatus.REVOKED.value, now, grant_id),
                )
                self.store.append_in_transaction(
                    aggregate_id=f"standing_grant:{grant_id}",
                    execution_id=current.mission_id or grant_id,
                    event_type="AuditNote",
                    actor=str(actor or "owner"),
                    payload={"kind": "standing_grant_revoked", "grant_id": grant_id, "reason": safe_reason},
                )
            updated = connection.execute("SELECT * FROM standing_grants WHERE grant_id = ?", (grant_id,)).fetchone()
            return StandingGrant.from_row(updated)

    def consume(self, grant_id: str) -> StandingGrant:
        """Atomically verify ACTIVE + signature + expiry + remaining quota and increment `used_count`."""
        self._require_secret()
        now_dt = datetime.now(UTC)
        now = now_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
        with self.store.transaction() as connection:
            row = connection.execute("SELECT * FROM standing_grants WHERE grant_id = ?", (grant_id,)).fetchone()
            if row is None:
                raise StandingGrantError(f"unknown standing grant: {grant_id}")
            grant = StandingGrant.from_row(row)
            if grant.status is not StandingGrantStatus.ACTIVE:
                raise StandingGrantError(f"standing grant {grant_id} is {grant.status.value}")
            if not self.verify_signature(grant):
                raise StandingGrantError(f"standing grant {grant_id} signature verification failed")
            exp_dt = _parse_iso_utc(grant.expires_at)
            if exp_dt is None or exp_dt <= now_dt:
                connection.execute(
                    "UPDATE standing_grants SET status = ?, updated_at = ? WHERE grant_id = ?",
                    (StandingGrantStatus.EXPIRED.value, now, grant_id),
                )
                raise StandingGrantError(f"standing grant {grant_id} is expired")
            if grant.used_count >= grant.max_uses:
                connection.execute(
                    "UPDATE standing_grants SET status = ?, updated_at = ? WHERE grant_id = ?",
                    (StandingGrantStatus.EXHAUSTED.value, now, grant_id),
                )
                raise StandingGrantError(f"standing grant {grant_id} is exhausted")
            new_count = grant.used_count + 1
            new_status = StandingGrantStatus.EXHAUSTED.value if new_count >= grant.max_uses else StandingGrantStatus.ACTIVE.value
            connection.execute(
                "UPDATE standing_grants SET used_count = ?, status = ?, updated_at = ? WHERE grant_id = ? AND status = 'ACTIVE'",
                (new_count, new_status, now, grant_id),
            )
            self.store.append_in_transaction(
                aggregate_id=f"standing_grant:{grant_id}",
                execution_id=grant.mission_id or grant_id,
                event_type="AuditNote",
                actor="harness.standing_grants",
                payload={"kind": "standing_grant_consumed", "grant_id": grant_id, "used_count": new_count, "status": new_status},
            )
            updated = connection.execute("SELECT * FROM standing_grants WHERE grant_id = ?", (grant_id,)).fetchone()
            return StandingGrant.from_row(updated)

    def tripwire_on_taint(self, *, mission_id: str = "", reason: str = "session_tainted") -> int:
        """Immediately revoke matching mission grants AND global (`mission_id == ''`) ACTIVE grants."""
        clean_mid = str(mission_id or "").strip()
        safe_reason = redact_text(str(reason or "session_tainted"))[:300]
        now = utc_now()
        with self.store.transaction() as connection:
            if clean_mid:
                rows = connection.execute(
                    "SELECT * FROM standing_grants WHERE status = 'ACTIVE' AND (mission_id = ? OR mission_id = '')",
                    (clean_mid,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM standing_grants WHERE status = 'ACTIVE'",
                ).fetchall()
            if not rows:
                return 0
            for row in rows:
                gid = str(row["grant_id"])
                mid = str(row["mission_id"] or "")
                connection.execute(
                    "UPDATE standing_grants SET status = ?, updated_at = ? WHERE grant_id = ? AND status = 'ACTIVE'",
                    (StandingGrantStatus.REVOKED.value, now, gid),
                )
                self.store.append_in_transaction(
                    aggregate_id=f"standing_grant:{gid}",
                    execution_id=clean_mid or mid or gid,
                    event_type="AuditNote",
                    actor="harness.taint_tripwire",
                    payload={"kind": "standing_grant_tripwired", "grant_id": gid, "mission_id": mid, "reason": safe_reason},
                )
            return len(rows)


class StandingGrantEvaluator:
    """Read-only evaluator checking StandingGrant eligibility without consuming quota."""

    def __init__(self, grant_store: StandingGrantStore) -> None:
        self.grant_store = grant_store

    def evaluate(
        self,
        spec: ToolSpec,
        call: ToolCall,
        *,
        mission_id: str = "",
        session_tainted: bool = False,
    ) -> StandingGrant | None:
        if session_tainted:
            return None
        if is_tool_permanently_forbidden(spec.name, spec.risk_level):
            return None
        if not self.grant_store._resolve_secret().strip():
            return None
        now_dt = datetime.now(UTC)
        clean_mid = str(mission_id or "").strip()
        candidates = self.grant_store.list_grants(status=StandingGrantStatus.ACTIVE.value)
        for grant in candidates:
            if grant.mission_id and grant.mission_id != clean_mid:
                continue
            if grant.tool_name != spec.name:
                continue
            if grant.used_count >= grant.max_uses:
                continue
            exp_dt = _parse_iso_utc(grant.expires_at)
            if exp_dt is None or exp_dt <= now_dt:
                continue
            if not self.grant_store.verify_signature(grant):
                continue
            if not _arg_matches_scope(call.arguments, grant.arg_scope):
                continue
            return grant
        return None

    def evaluate_and_consume(
        self,
        spec: ToolSpec,
        call: ToolCall,
        *,
        mission_id: str = "",
        session_tainted: bool = False,
    ) -> StandingGrant | None:
        grant = self.evaluate(spec, call, mission_id=mission_id, session_tainted=session_tainted)
        if grant is None:
            return None
        try:
            return self.grant_store.consume(grant.grant_id)
        except StandingGrantError:
            return None
