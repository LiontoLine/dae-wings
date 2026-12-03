"""Built-in sandboxed shell tool governed by BoundaryGuard and DriverRegistry."""

from __future__ import annotations

import json
import shlex
from typing import Any

from daedalus.domain.spec import BoundarySpec, MetaSpec, NetworkPolicy
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.workspace import ExecutionWorkspace
from daedalus.infrastructure.sandbox.probe import DriverRegistry
from daedalus.security.boundary import BoundaryGuard


def register_shell_tool(
    registry: ToolRegistry,
    workspace: ExecutionWorkspace,
    *,
    boundary: BoundarySpec | None = None,
    meta: MetaSpec | None = None,
    driver_registry: DriverRegistry | None = None,
    risk_level: ActionRiskLevel = ActionRiskLevel.REVERSIBLE_LOCAL,
) -> None:
    """Register `safe_shell`, enforcing command boundaries and OS/container isolation."""
    effective_boundary = boundary or BoundarySpec(
        boundary_id="dots-shell-boundary",
        goal_id="dots-shell",
        fs_whitelist=("**",),
        network_policy=NetworkPolicy.DENY,
        max_runtime_sec=60,
        isolation="auto",
    )
    guard = BoundaryGuard(boundary=effective_boundary, meta=meta or MetaSpec.default())
    drivers = driver_registry or DriverRegistry.default()

    def _handle_shell(args: dict[str, Any]) -> ToolResult:
        command = str(args["command"]).strip()
        timeout_sec = min(
            int(args.get("timeout_sec", effective_boundary.max_runtime_sec)),
            int(effective_boundary.max_runtime_sec),
        )
        decision = guard.check_command(command)
        if not decision.allowed:
            raise BoundaryViolation("; ".join(decision.violations))

        choice = drivers.select(effective_boundary, requested=effective_boundary.isolation)
        argv = shlex.split(command)
        if not argv:
            return ToolResult(call_id="", tool_name="safe_shell", ok=False, error="empty command")

        outcome = choice.driver.run(
            worktree=workspace.root,
            command=argv,
            timeout_sec=max(1, timeout_sec),
            boundary=effective_boundary,
        )
        payload = {
            "driver": choice.driver.name,
            "exit_code": outcome.exit_code,
            "timed_out": outcome.timed_out,
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
        }
        return ToolResult(
            call_id="",
            tool_name="safe_shell",
            ok=outcome.ok,
            output=json.dumps(payload, ensure_ascii=False),
            error="" if outcome.ok else f"command exited with code {outcome.exit_code}",
            extra={"driver": choice.driver.name, "exit_code": outcome.exit_code},
        )

    registry.register(
        ToolSpec(
            name="safe_shell",
            description=(
                "Run a bounded command inside the active workspace under BoundaryGuard and the "
                "selected sandbox driver (container / seatbelt / host-process)."
            ),
            risk_level=risk_level,
            input_schema={
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": {"type": "string", "minLength": 1, "maxLength": 2000},
                    "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 300},
                },
                "additionalProperties": False,
            },
        ),
        _handle_shell,
        replace_existing=True,
    )
