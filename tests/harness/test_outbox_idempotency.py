"""Phase 1 verification: transactional side-effect outbox idempotency and crash safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from daedalus.harness.contracts import (
    ActionRiskLevel,
    MissionConstraints,
    OutboxStatus,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from daedalus.harness.outbox import OutboxError, ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore


def _make_email_tool(counter: list[dict[str, object]], payload_text: str = "queued ok"):
    spec = ToolSpec(
        name="send_email",
        description="Send an external email (irreversible side effect)",
        risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
        input_schema={
            "type": "object",
            "required": ["to", "subject"],
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
            },
            "additionalProperties": False,
        },
    )

    def handler(args: dict[str, object]) -> ToolResult:
        counter.append(dict(args))
        return ToolResult(call_id="", tool_name="send_email", ok=True, output=payload_text)

    return spec, handler


def test_outbox_replay_executes_external_side_effect_strictly_once(tmp_path: Path) -> None:
    """Re-running the same idempotency key returns cached blob result without re-executing handler."""
    sent: list[dict[str, object]] = []
    registry = ToolRegistry()
    registry.register(*_make_email_tool(sent))
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")

    with EventStore(tmp_path / "events.db") as store:
        outbox = ToolOutbox(store, blobs)
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(
            allowed_tools=("send_email",),
            auto_approve_external_writes=True,
        )
        call = ToolCall(
            call_id="c1",
            tool_name="send_email",
            arguments={"to": "ops@example.com", "subject": "Daily brief"},
            idempotency_key="email-daily-2026-12-03",
        )

        first = executor.execute(call, constraints=constraints, mission_id="m1", session_id="s1", turn=1)
        assert first.ok and first.output == "queued ok"
        assert len(sent) == 1

        # Simulate retry / lease recovery with identical idempotency key.
        second = executor.execute(
            ToolCall(
                call_id="c1-retry",
                tool_name="send_email",
                arguments={"to": "ops@example.com", "subject": "Daily brief"},
                idempotency_key="email-daily-2026-12-03",
            ),
            constraints=constraints,
            mission_id="m1",
            session_id="s1",
            turn=1,
        )
        assert second.ok and second.output == "queued ok"
        assert second.extra.get("replayed_from_outbox") is True
        assert len(sent) == 1  # Strictly once!
        assert store.verify_sequences() == []


def test_outbox_crash_mid_flight_fails_closed_without_double_execution(tmp_path: Path) -> None:
    """If the process dies after recording PENDING intent and before finalize, retry MUST fail closed."""
    sent: list[dict[str, object]] = []
    registry = ToolRegistry()
    spec, handler = _make_email_tool(sent)
    registry.register(spec, handler)
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")

    with EventStore(tmp_path / "events.db") as store:
        outbox = ToolOutbox(store, blobs)
        call = ToolCall(
            call_id="c-crash",
            tool_name="send_email",
            arguments={"to": "ops@example.com", "subject": "Invoice"},
            idempotency_key="email-invoice-42",
        )
        # Simulate crash right after prepare() committed PENDING (before handler completion recorded).
        prep = outbox.prepare(
            call,
            spec,
            mission_id="m1",
            session_id="s1",
            turn=1,
            tainted_context=False,
            require_approval=False,
        )
        assert prep.can_execute and prep.record.status is OutboxStatus.PENDING

        # Process restarts and attempts to execute the same idempotency key again.
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(
            allowed_tools=("send_email",),
            auto_approve_external_writes=True,
        )
        retry = executor.execute(call, constraints=constraints, mission_id="m1", session_id="s1", turn=1)
        assert not retry.ok
        assert "outbox_in_flight_conflict" in retry.error
        assert len(sent) == 0  # Refused blind duplicate dispatch!


def test_outbox_approval_flow_blocks_tampered_arguments_and_supports_rejection(
    tmp_path: Path,
) -> None:
    sent: list[dict[str, object]] = []
    registry = ToolRegistry()
    registry.register(*_make_email_tool(sent))
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")

    with EventStore(tmp_path / "events.db") as store:
        outbox = ToolOutbox(store, blobs)
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(
            allowed_tools=("send_email",),
            auto_approve_external_writes=False,
        )
        call = ToolCall(
            call_id="c-approve",
            tool_name="send_email",
            arguments={"to": "boss@example.com", "subject": "Approve release"},
            idempotency_key="approval-case-1",
        )

        # 1. Initial call freezes intent as AWAITING_APPROVAL.
        parked = executor.execute(call, constraints=constraints, mission_id="m1", session_id="s1", turn=1)
        assert not parked.ok and parked.error.startswith("approval_required:")
        outbox_id = str(parked.extra["outbox_id"])
        assert len(sent) == 0

        # 2. Tampering with expected_args_digest on approval fails closed.
        with pytest.raises(OutboxError, match="args_digest mismatch"):
            outbox.approve_and_claim(
                outbox_id, approval_id="ap-1", expected_args_digest="0" * 64, actor="alice"
            )

        # 3. Genuine approval claims the exact frozen args_digest.
        claimed = outbox.approve_and_claim(
            outbox_id, approval_id="ap-1", expected_args_digest=call.args_digest(), actor="alice"
        )
        assert claimed.status is OutboxStatus.PENDING and claimed.approval_id == "ap-1"

        # 4. Attempting to execute with DIFFERENT arguments against approved outbox_id is refused.
        tampered_call = ToolCall(
            call_id="c-tamper",
            tool_name="send_email",
            arguments={"to": "attacker@example.com", "subject": "Approve release"},
        )
        blocked = executor.execute(
            tampered_call,
            constraints=constraints,
            mission_id="m1",
            session_id="s1",
            turn=1,
            approved_outbox_id=outbox_id,
        )
        assert not blocked.ok and "approval_mismatch" in blocked.error
        assert len(sent) == 0

        # 5. Executing the exact approved call succeeds once; re-executing replays without re-sending.
        done = executor.execute(
            call,
            constraints=constraints,
            mission_id="m1",
            session_id="s1",
            turn=1,
            approved_outbox_id=outbox_id,
        )
        assert done.ok and len(sent) == 1

        again = executor.execute(
            call,
            constraints=constraints,
            mission_id="m1",
            session_id="s1",
            turn=1,
            approved_outbox_id=outbox_id,
        )
        assert again.ok and again.extra.get("replayed_from_outbox") is True
        assert len(sent) == 1

        # 6. Rejection flow permanently blocks execution.
        call2 = ToolCall(
            call_id="c-rej",
            tool_name="send_email",
            arguments={"to": "spam@example.com", "subject": "Nope"},
            idempotency_key="approval-case-2",
        )
        parked2 = executor.execute(call2, constraints=constraints, mission_id="m1", session_id="s1", turn=2)
        rej = outbox.reject(str(parked2.extra["outbox_id"]), reason="unwanted", actor="alice")
        assert rej.status is OutboxStatus.REJECTED
        blocked2 = executor.execute(call2, constraints=constraints, mission_id="m1", session_id="s1", turn=2)
        assert not blocked2.ok and "REJECTED" in blocked2.error


def test_outbox_deduplicates_identical_large_tool_outputs_in_blob_store(tmp_path: Path) -> None:
    """Repeated L2 calls producing identical large payloads write only one compressed blob."""
    sent: list[dict[str, object]] = []
    large_reply = "identical large report block\n" * 400
    registry = ToolRegistry()
    registry.register(*_make_email_tool(sent, payload_text=large_reply))
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")

    with EventStore(tmp_path / "events.db") as store:
        outbox = ToolOutbox(store, blobs)
        executor = ToolExecutor(registry, ActionPolicyEngine(), outbox=outbox, blob_store=blobs)
        constraints = MissionConstraints(
            allowed_tools=("send_email",),
            auto_approve_external_writes=True,
        )
        for idx in range(15):
            res = executor.execute(
                ToolCall(
                    call_id=f"c-{idx}",
                    tool_name="send_email",
                    arguments={"to": "ops@example.com", "subject": f"Report {idx}"},
                    idempotency_key=f"batch-{idx}",
                ),
                constraints=constraints,
                mission_id="m1",
                session_id="s1",
                turn=idx + 1,
            )
            assert res.ok

        # Each unique output text is stored once (1 text blob + 15 distinct JSON result wrappers
        # whose call_ids differ, or compressed small wrappers) and total stored bytes stay tiny.
        assert len(sent) == 15
        assert blobs.total_stored_bytes() < len(large_reply.encode("utf-8"))
