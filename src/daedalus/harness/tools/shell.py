"""Built-in sandboxed shell tool governed by BoundaryGuard and DriverRegistry."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
from pathlib import Path
from typing import Any

from daedalus.domain.spec import BoundarySpec, MetaSpec, NetworkPolicy
from daedalus.errors import BoundaryViolation
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.workspace import ExecutionWorkspace
from daedalus.infrastructure.sandbox.probe import DriverRegistry
from daedalus.security.boundary import BoundaryGuard


_MAX_SOURCE_SNAPSHOT_BYTES = 2_000_000


def _snapshot_sources(workspace_root: Path) -> dict[str, tuple[str, bytes | None]]:
    """Capture path -> (digest_or_kind, optional_bytes) for the read-only `sources/` tree."""
    sources_dir = workspace_root / "sources"
    snap: dict[str, tuple[str, bytes | None]] = {}
    if not sources_dir.exists() and not sources_dir.is_symlink():
        return snap
    if sources_dir.is_symlink():
        snap["__root__"] = (f"symlink:{os.readlink(sources_dir)}", None)
        return snap
    for dirpath, dirnames, filenames in os.walk(sources_dir, followlinks=False):
        cur = Path(dirpath)
        for dname in sorted(dirnames):
            cand = cur / dname
            rel = cand.relative_to(sources_dir).as_posix()
            if cand.is_symlink():
                snap[rel] = (f"symlink:{os.readlink(cand)}", None)
        for fname in sorted(filenames):
            cand = cur / fname
            rel = cand.relative_to(sources_dir).as_posix()
            if cand.is_symlink():
                snap[rel] = (f"symlink:{os.readlink(cand)}", None)
                continue
            try:
                st = cand.stat()
                if st.st_size <= _MAX_SOURCE_SNAPSHOT_BYTES:
                    raw = cand.read_bytes()
                    snap[rel] = (hashlib.sha256(raw).hexdigest(), raw)
                else:
                    snap[rel] = (f"size:{st.st_size}:mtime:{st.st_mtime_ns}", None)
            except OSError:
                snap[rel] = ("unreadable", None)
    return snap


def _verify_and_restore_sources(
    workspace_root: Path,
    before: dict[str, tuple[str, bytes | None]],
) -> None:
    """Enforce `sources/` immutability across `safe_shell`, restoring tampered files if changed."""
    after = _snapshot_sources(workspace_root)
    before_sigs = {k: v[0] for k, v in before.items()}
    after_sigs = {k: v[0] for k, v in after.items()}
    if before_sigs == after_sigs:
        return

    sources_dir = workspace_root / "sources"
    # Best-effort rollback of added/tampered/deleted entries under `sources/`.
    for rel in sorted(set(after) - set(before), reverse=True):
        if rel == "__root__":
            continue
        target = sources_dir / rel
        try:
            if target.is_symlink() or target.is_file():
                target.unlink()
        except OSError:
            pass
    for rel, (sig, raw) in before.items():
        if rel == "__root__" or raw is None:
            continue
        if after_sigs.get(rel) != sig:
            target = sources_dir / rel
            try:
                if target.is_symlink():
                    target.unlink()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            except OSError:
                pass
    raise BoundaryViolation(
        "safe_shell attempted to modify read-only sources/ directory; modifications were reverted"
    )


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

        sources_before = _snapshot_sources(workspace.root)
        outcome = choice.driver.run(
            worktree=workspace.root,
            command=argv,
            timeout_sec=max(1, timeout_sec),
            boundary=effective_boundary,
        )
        _verify_and_restore_sources(workspace.root, sources_before)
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
