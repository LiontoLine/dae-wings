"""Universal tool registry, strict JSON Schema validation, and gated ToolExecutor.

Every tool — built-in or MCP-discovered — executes strictly through `ToolExecutor`:

    validate_arguments -> ActionPolicyEngine -> ToolOutbox (L2/L3) -> handler
    -> redact & ContentAddressedBlobStore -> truncate -> taint wrap -> finalize
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any

from daedalus.errors import BoundaryViolation, DaedalusError
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    OutboxStatus,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.outbox import OutboxError, ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine, PolicyVerdict, wrap_tainted_output
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.redact import redact_text

ToolHandler = Callable[[dict[str, Any]], ToolResult]


class SchemaValidationError(DaedalusError):
    code = "tool_schema_invalid"


def _check_type(expected: str, value: Any) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _validate_node(schema: dict[str, Any], value: Any, path: str) -> list[str]:
    errors: list[str] = []
    expected_type = schema.get("type")
    if isinstance(expected_type, str) and not _check_type(expected_type, value):
        return [f"{path}: expected {expected_type}, got {type(value).__name__}"]
    if isinstance(expected_type, list) and not any(_check_type(t, value) for t in expected_type):
        return [f"{path}: expected one of {expected_type}, got {type(value).__name__}"]

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in allowed enum {schema['enum']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: value {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: value {value} > maximum {schema['maximum']}")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            errors.append(f"{path}: item count {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            errors.append(f"{path}: item count {len(value)} > maxItems {schema['maxItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                errors.extend(_validate_node(item_schema, item, f"{path}[{idx}]"))

    if isinstance(value, dict):
        required = schema.get("required") or ()
        for req in required:
            if req not in value:
                errors.append(f"{path}: missing required field {req!r}")
        properties = schema.get("properties")
        additional = schema.get("additionalProperties", not isinstance(properties, dict))
        if isinstance(properties, dict):
            for key, item_val in value.items():
                if key in properties:
                    prop_schema = properties[key]
                    if isinstance(prop_schema, dict):
                        errors.extend(_validate_node(prop_schema, item_val, f"{path}.{key}"))
                elif additional is False:
                    errors.append(f"{path}: unexpected field {key!r}")
                elif isinstance(additional, dict):
                    errors.extend(_validate_node(additional, item_val, f"{path}.{key}"))
    return errors


def validate_arguments(schema: dict[str, Any], arguments: dict[str, Any]) -> None:
    """Validate tool call arguments strictly against a JSON Schema object."""
    if not isinstance(arguments, dict):
        raise SchemaValidationError("tool arguments must be a JSON object")
    if not schema:
        return
    errors = _validate_node(schema, arguments, "$")
    if errors:
        raise SchemaValidationError("; ".join(errors[:8]))


@dataclass(frozen=True, slots=True)
class RegisteredTool:
    spec: ToolSpec
    handler: ToolHandler


def _tool_matches_allowlist(tool_name: str, allowed: set[str]) -> bool:
    if tool_name in allowed:
        return True
    if tool_name.startswith("mcp."):
        for pat in allowed:
            if pat == "mcp.*":
                return True
            if pat.endswith(".*") and pat.startswith("mcp.") and tool_name.startswith(pat[:-1]):
                return True
    return False


class ToolRegistry:
    """In-memory catalog of all tools available to a Dots harness runtime."""

    def __init__(self) -> None:
        self._tools: dict[str, RegisteredTool] = {}

    def register(
        self,
        spec: ToolSpec,
        handler: ToolHandler,
        *,
        replace_existing: bool = False,
    ) -> None:
        if not spec.name.strip():
            raise ValueError("tool name must be non-empty")
        if spec.name in self._tools and not replace_existing:
            raise ValueError(f"tool already registered: {spec.name!r}")
        self._tools[spec.name] = RegisteredTool(spec=spec, handler=handler)

    def get(self, name: str) -> RegisteredTool | None:
        return self._tools.get(name)

    def list_specs(self) -> tuple[ToolSpec, ...]:
        return tuple(self._tools[name].spec for name in sorted(self._tools))

    def retain_only(self, allowed_names: Iterable[str]) -> None:
        keep = set(allowed_names)
        for name in list(self._tools):
            if not _tool_matches_allowlist(name, keep):
                self._tools.pop(name, None)

    def describe_for_model(self, allowed_tools: tuple[str, ...] = ()) -> list[dict[str, Any]]:
        specs = self.list_specs()
        if allowed_tools:
            allowed = set(allowed_tools)
            specs = tuple(s for s in specs if _tool_matches_allowlist(s.name, allowed))
        return [s.to_dict() for s in specs]


class ToolExecutor:
    """Single non-bypassable choke point executing Dots tool calls safely."""

    def __init__(
        self,
        registry: ToolRegistry,
        policy: ActionPolicyEngine,
        *,
        outbox: ToolOutbox | None = None,
        blob_store: ContentAddressedBlobStore | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy
        self.outbox = outbox
        self.blob_store = blob_store

    def _release_unstarted_approved_outbox(
        self,
        approved_outbox_id: str,
        *,
        call: ToolCall,
        reason: str,
    ) -> None:
        """Release a pre-execution blocked approved outbox ONLY if call matches the approved digest."""
        if not approved_outbox_id or self.outbox is None:
            return
        try:
            rec = self.outbox.get(approved_outbox_id)
            if rec is None or rec.tool_name != call.tool_name or rec.args_digest != call.args_digest():
                return
            self.outbox.release_to_awaiting(
                approved_outbox_id,
                reason=f"pre_exec_blocked: {reason[:320]}",
                actor="tool_executor",
            )
        except Exception:  # noqa: BLE001 - best-effort release on invalid/unknown outbox_id
            pass

    def execute(
        self,
        call: ToolCall,
        *,
        constraints: MissionConstraints,
        mission_id: str = "",
        session_id: str = "",
        turn: int = 1,
        session_tainted: bool = False,
        approved_outbox_id: str = "",
        parallel_l0: bool = False,
    ) -> ToolResult:
        entry = self.registry.get(call.tool_name)
        if entry is None:
            err = f"unknown_tool: {call.tool_name!r}"
            self._release_unstarted_approved_outbox(approved_outbox_id, call=call, reason=err)
            return ToolResult(
                call_id=call.call_id,
                tool_name=call.tool_name,
                ok=False,
                error=err,
            )

        spec = entry.spec
        try:
            validate_arguments(spec.input_schema, call.arguments)
        except SchemaValidationError as error:
            err = f"invalid_arguments: {error.message}"
            self._release_unstarted_approved_outbox(approved_outbox_id, call=call, reason=err)
            return ToolResult(
                call_id=call.call_id,
                tool_name=spec.name,
                ok=False,
                error=err,
            )

        decision = self.policy.evaluate(
            spec,
            call,
            constraints,
            session_tainted=session_tainted,
            mission_id=mission_id,
        )
        # A registry or policy change after preflight must never turn a worker
        # into an outbox/side-effect dispatcher.
        if parallel_l0 and (
            spec.risk_level is not ActionRiskLevel.READ_ONLY
            or decision.verdict is not PolicyVerdict.ALLOW
            or decision.requires_approval
            or decision.requires_outbox
            or approved_outbox_id
        ):
            return ToolResult(
                call_id=call.call_id,
                tool_name=spec.name,
                ok=False,
                error=f"policy_denied: parallel L0 admission changed: {decision.reason}",
                tainted=True,
                extra={"policy": decision.to_dict()},
            )
        if decision.verdict is PolicyVerdict.DENY:
            err = f"policy_denied: {decision.reason}"
            self._release_unstarted_approved_outbox(approved_outbox_id, call=call, reason=err)
            return ToolResult(
                call_id=call.call_id,
                tool_name=spec.name,
                ok=False,
                error=err,
                extra={"policy": decision.to_dict()},
            )

        active_outbox_id = ""
        if approved_outbox_id or decision.requires_outbox or decision.requires_approval:
            if self.outbox is None:
                return ToolResult(
                    call_id=call.call_id,
                    tool_name=spec.name,
                    ok=False,
                    error="outbox_unavailable: L2/L3 tools require a transactional ToolOutbox",
                    extra={"policy": decision.to_dict()},
                )
            if approved_outbox_id:
                record = self.outbox.get(approved_outbox_id)
                if record is None:
                    return ToolResult(
                        call_id=call.call_id,
                        tool_name=spec.name,
                        ok=False,
                        error=f"invalid_approval_outbox: unknown {approved_outbox_id!r}",
                    )
                if record.tool_name != spec.name or record.args_digest != call.args_digest():
                    return ToolResult(
                        call_id=call.call_id,
                        tool_name=spec.name,
                        ok=False,
                        error=("approval_mismatch: call arguments do not match approved outbox digest"),
                    )
                if record.status is OutboxStatus.EXECUTED:
                    cached = self.outbox._load_cached_result(record)
                    if cached is not None:
                        return replace(cached, call_id=call.call_id)
                if record.status is not OutboxStatus.PENDING or not record.approval_id:
                    return ToolResult(
                        call_id=call.call_id,
                        tool_name=spec.name,
                        ok=False,
                        error=f"approval_not_ready: outbox status={record.status.value}",
                    )
                active_outbox_id = record.outbox_id
            else:
                outcome = self.outbox.prepare(
                    call,
                    spec,
                    mission_id=mission_id,
                    session_id=session_id,
                    turn=turn,
                    tainted_context=session_tainted,
                    require_approval=decision.requires_approval,
                )
                if outcome.replayed and outcome.cached_result is not None:
                    return replace(outcome.cached_result, call_id=call.call_id)
                if outcome.in_flight_conflict:
                    return ToolResult(
                        call_id=call.call_id,
                        tool_name=spec.name,
                        ok=False,
                        error=(
                            "outbox_in_flight_conflict: prior side-effect intent is still PENDING; "
                            "refusing duplicate execution without reconciliation"
                        ),
                        extra={
                            "outbox_id": outcome.record.outbox_id,
                            "idempotency_key": outcome.record.idempotency_key,
                        },
                    )
                if not outcome.can_execute:
                    return ToolResult(
                        call_id=call.call_id,
                        tool_name=spec.name,
                        ok=False,
                        error=(
                            "approval_required: " + decision.reason
                            if outcome.record.status is OutboxStatus.AWAITING_APPROVAL
                            else f"outbox_blocked: status={outcome.record.status.value}"
                        ),
                        extra={
                            "outbox_id": outcome.record.outbox_id,
                            "idempotency_key": outcome.record.idempotency_key,
                            "outbox_status": outcome.record.status.value,
                            "approval_required": (outcome.record.status is OutboxStatus.AWAITING_APPROVAL),
                            "policy": decision.to_dict(),
                        },
                    )
                active_outbox_id = outcome.record.outbox_id
                if decision.matched_grant_id:
                    sg_source = self.policy.standing_grants
                    sg_store = getattr(sg_source, "grant_store", sg_source)
                    if sg_store is None or not hasattr(sg_store, "consume"):
                        self.outbox.release_to_awaiting(
                            active_outbox_id,
                            reason="standing_grant_store_unavailable",
                            actor="tool_executor",
                        )
                        return ToolResult(
                            call_id=call.call_id,
                            tool_name=spec.name,
                            ok=False,
                            error="approval_required: standing grant store unavailable (fail-closed)",
                            extra={
                                "outbox_id": active_outbox_id,
                                "idempotency_key": outcome.record.idempotency_key,
                                "outbox_status": OutboxStatus.AWAITING_APPROVAL.value,
                                "approval_required": True,
                                "policy": decision.to_dict(),
                            },
                        )
                    from daedalus.harness.standing_grants import StandingGrantError

                    try:
                        if mission_id or session_id:
                            self.outbox.assert_mission_session_executable(
                                mission_id=mission_id,
                                session_id=session_id,
                            )
                        sg_store.consume(decision.matched_grant_id)
                    except (StandingGrantError, OutboxError) as grant_err:
                        self.outbox.release_to_awaiting(
                            active_outbox_id,
                            reason=f"standing_grant_consume_failed: {grant_err}",
                            actor="tool_executor",
                        )
                        return ToolResult(
                            call_id=call.call_id,
                            tool_name=spec.name,
                            ok=False,
                            error=f"approval_required: standing grant unavailable: {grant_err}",
                            extra={
                                "outbox_id": active_outbox_id,
                                "idempotency_key": outcome.record.idempotency_key,
                                "outbox_status": OutboxStatus.AWAITING_APPROVAL.value,
                                "approval_required": True,
                                "policy": decision.to_dict(),
                            },
                        )

        if active_outbox_id and self.outbox is not None:
            try:
                self.outbox.mark_execution_started(
                    active_outbox_id,
                    mission_id=mission_id,
                    session_id=session_id,
                    expected_tool_name=spec.name,
                    expected_args_digest=call.args_digest(),
                    require_approved=bool(approved_outbox_id),
                    require_running_mission=True,
                )
            except OutboxError as error:
                return ToolResult(
                    call_id=call.call_id,
                    tool_name=spec.name,
                    ok=False,
                    error=f"outbox_not_executable: {error}",
                )
        elif self.outbox is not None and (mission_id or session_id):
            # Non-outbox tools (e.g. local writes / coding_repo) also check mission & session
            # ownership inside the serialized SQLite write transaction right before handler dispatch (`P0.1`).
            try:
                self.outbox.assert_mission_session_executable(
                    mission_id=mission_id,
                    session_id=session_id,
                )
            except OutboxError as error:
                return ToolResult(
                    call_id=call.call_id,
                    tool_name=spec.name,
                    ok=False,
                    error=f"mission_not_executable: {error}",
                )

        def _persist_outbox_outcome(result_to_record: ToolResult) -> ToolResult:
            if not active_outbox_id or self.outbox is None:
                return result_to_record
            try:
                self.outbox.record_outcome(active_outbox_id, result_to_record)
                return result_to_record
            except OutboxError as outbox_err:
                persist_note = f"outbox_persist_failed: {outbox_err}"
                merged_extra = dict(result_to_record.extra)
                merged_extra["outbox_persist_error"] = persist_note
                merged_error = (
                    f"{result_to_record.error}; {persist_note}"
                    if result_to_record.error
                    else persist_note
                )
                return replace(result_to_record, ok=False, error=merged_error, extra=merged_extra)

        try:
            arguments = dict(call.arguments)
            if session_tainted and spec.name in {"memory_save", "memory_propose_preference"}:
                # A handler must not depend on the model or an optional live
                # taint provider for the provenance of the current call.
                arguments["tainted"] = True
            raw_result = entry.handler(arguments)
        except BoundaryViolation as error:
            final = ToolResult(
                call_id=call.call_id,
                tool_name=spec.name,
                ok=False,
                error=f"boundary_violation: {redact_text(error.message)}",
                tainted=True,
            )
            return _persist_outbox_outcome(final)
        except Exception as error:  # noqa: BLE001 - tool failures must be contained, never crash harness
            final = ToolResult(
                call_id=call.call_id,
                tool_name=spec.name,
                ok=False,
                error=f"tool_error: {type(error).__name__}: {redact_text(str(error))[:400]}",
                tainted=True,
            )
            return _persist_outbox_outcome(final)

        # Post-processing: redact -> deduplicated blob storage -> bounded truncation -> taint wrap.
        redacted_output = redact_text(raw_result.output)
        redacted_error = redact_text(raw_result.error) if raw_result.error else ""
        blob_sha = raw_result.blob_sha256
        if not blob_sha and self.blob_store is not None and redacted_output:
            blob_sha = self.blob_store.put_text(redacted_output, redact_secrets=False).sha256

        truncated = raw_result.truncated
        bounded_output = redacted_output
        if spec.max_output_chars > 0 and len(bounded_output) > spec.max_output_chars:
            bounded_output = bounded_output[: spec.max_output_chars] + f"\n...[truncated; full redacted output stored in blob {blob_sha or 'n/a'}]"
            truncated = True

        tainted = bool(spec.produces_tainted_output or raw_result.tainted)
        if tainted and bounded_output:
            bounded_output = wrap_tainted_output(spec.name, bounded_output)

        extra = dict(raw_result.extra)
        if active_outbox_id:
            extra["outbox_id"] = active_outbox_id

        final_result = ToolResult(
            call_id=call.call_id,
            tool_name=spec.name,
            ok=raw_result.ok,
            output=bounded_output,
            error=redacted_error,
            tainted=tainted,
            blob_sha256=blob_sha,
            snapshot_id=raw_result.snapshot_id,
            truncated=truncated,
            extra=extra,
        )
        return _persist_outbox_outcome(final_result)
