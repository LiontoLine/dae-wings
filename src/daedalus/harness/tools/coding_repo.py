"""Built-in specialist tool wrapping Daedalus's deterministic Git+Tier1/Tier2 coding engine.

Instead of forcing every personal-agent task into Git worktrees, Dots routes
verified repository code edits through `coding_repo`. Worktrees are created in a
scoped temporary root and cleaned up strictly in `try/finally` so repeated runs
never leak multi-GB repository copies onto disk; structured run receipts are
stored once in `ContentAddressedBlobStore`.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from daedalus.application.identity import OwnerRegistry
from daedalus.application.orchestrator import RunOrchestrator
from daedalus.application.planner import DeterministicPlanner, PlanRequest
from daedalus.application.scheduler import Quota
from daedalus.application.worker import CodingWorker
from daedalus.domain.ids import new_id
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.store.event_store import EventStore

WorkerProvider = Callable[[Path, str], CodingWorker]


def register_coding_repo_tool(
    registry: ToolRegistry,
    *,
    store: EventStore,
    blob_store: ContentAddressedBlobStore,
    worker_provider: WorkerProvider,
    allowed_repo_roots: tuple[Path, ...] = (),
    isolation: str = "auto",
    identity: OwnerRegistry | None = None,
) -> None:
    """Register `coding_repo`, exposing Daedalus's verified coding loop as a Dots tool."""
    resolved_roots = tuple(Path(r).resolve() for r in allowed_repo_roots)

    def _assert_repo_allowed(repo: Path) -> None:
        if not (repo / ".git").exists():
            raise ValueError(f"target is not a Git repository: {repo}")
        if resolved_roots:
            for allowed in resolved_roots:
                try:
                    repo.relative_to(allowed)
                    return
                except ValueError:
                    continue
            raise ValueError(f"repository path is outside allowed_repo_roots: {repo}")

    def _handle_coding_repo(args: dict[str, Any]) -> ToolResult:
        repo = Path(str(args["repo_path"])).expanduser().resolve()
        _assert_repo_allowed(repo)
        goal = str(args["goal"]).strip()
        target_paths = tuple(str(p).strip() for p in args["target_paths"] if str(p).strip())
        test_command = str(args.get("test_command", "")).strip()
        plan_only = bool(args.get("plan_only", False))

        planner = DeterministicPlanner()
        goal_id = new_id("dots_code")
        bundle = planner.plan(
            PlanRequest(
                request_id=new_id("req"),
                goal_id=goal_id,
                objective=goal,
                target_paths=target_paths,
                test_command=test_command,
                repo_path=str(repo),
            )
        )
        if isolation and bundle.boundary.isolation != isolation:
            bundle = replace(bundle, boundary=replace(bundle.boundary, isolation=isolation))
        if plan_only:
            plan_payload = {
                "status": "PLANNED",
                "spec_digest": bundle.digest(),
                "nodes": [n.node_id for n in bundle.plan.nodes],
                "writable_paths": list(bundle.boundary.fs_whitelist),
            }
            ref = blob_store.put_json(plan_payload)
            return ToolResult(
                call_id="",
                tool_name="coding_repo",
                ok=True,
                output=json.dumps(plan_payload, ensure_ascii=False),
                blob_sha256=ref.sha256,
            )

        # Ephemeral worktree root cleaned strictly in `finally` to prevent leaked clones.
        ephemeral_wt_root = Path(tempfile.mkdtemp(prefix="daedalus-dots-wt-"))
        try:
            worker = worker_provider(repo, goal)
            orchestrator = RunOrchestrator(
                store=store,
                identity=identity or OwnerRegistry(store),
                repo_path=repo,
                run_root=ephemeral_wt_root,
                bundle=bundle,
                worker=worker,
                quota=Quota(max_tokens_per_run=bundle.boundary.max_tokens_per_step * 4),
                retry_backoff_sec=0.0,
            )
            orchestrator.register_spec()
            run_result = orchestrator.run()
            receipt = {
                "run_id": orchestrator.run_id,
                "execution_id": orchestrator.execution_id,
                "spec_digest": bundle.digest(),
                "status": run_result.status,
                "promoted_commit": run_result.promoted_commit,
                "commits": list(run_result.commits),
                "escalated_steps": list(run_result.escalated_steps),
                "steps": [step.to_row() for step in run_result.steps],
                "notes": list(run_result.notes),
                "isolation": orchestrator.isolation.report.driver,
            }
            ref = blob_store.put_json(receipt)
            err_msg = (
                ""
                if run_result.status == "COMPLETED"
                else f"coding_repo finished with {run_result.status}"
            )
            return ToolResult(
                call_id="",
                tool_name="coding_repo",
                ok=run_result.status == "COMPLETED",
                output=json.dumps(receipt, ensure_ascii=False),
                error=err_msg,
                blob_sha256=ref.sha256,
                extra={
                    "run_id": orchestrator.run_id,
                    "promoted_commit": run_result.promoted_commit,
                },
            )
        finally:
            shutil.rmtree(ephemeral_wt_root, ignore_errors=True)

    registry.register(
        ToolSpec(
            name="coding_repo",
            description=(
                "Execute a verified code change inside a Git repository using Daedalus's "
                "frozen-spec planner, isolated Git worktree, Tier-1 deterministic gate, and "
                "fast-forward delivery."
            ),
            risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
            input_schema={
                "type": "object",
                "required": ["repo_path", "goal", "target_paths"],
                "properties": {
                    "repo_path": {"type": "string", "minLength": 1},
                    "goal": {"type": "string", "minLength": 1},
                    "target_paths": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string", "minLength": 1},
                    },
                    "test_command": {"type": "string"},
                    "plan_only": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
        ),
        _handle_coding_repo,
        replace_existing=True,
    )
