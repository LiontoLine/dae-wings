"""Built-in specialist tool for bounded Git worktree coding + deterministic test gating."""

from __future__ import annotations

import json
import shlex
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from daedalus.application.identity import OwnerRegistry
from daedalus.application.worker import CodingWorker, WorkerContext
from daedalus.domain.ids import new_id
from daedalus.domain.spec import (
    AcceptanceCriterion,
    AssertionKind,
    BoundarySpec,
    GoalSpec,
    MetaSpec,
    PlanNode,
    PlanSpec,
    SpecBundle,
)
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, _git
from daedalus.infrastructure.sandbox.probe import DriverRegistry
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.security.boundary import BoundaryGuard

WorkerProvider = Callable[[Path, str], CodingWorker]


def _build_bundle(
    *,
    goal_id: str,
    goal: str,
    target_paths: tuple[str, ...],
    test_command: str,
    isolation: str,
) -> SpecBundle:
    criteria = (
        AcceptanceCriterion(
            criterion_id="AC-TEST",
            kind=AssertionKind.TEST_RESULT,
            command=test_command,
            statement=goal,
        )
        if test_command
        else AcceptanceCriterion(
            criterion_id="AC-FILE",
            kind=AssertionKind.EXPECTED_FILE,
            path=target_paths[0],
            statement=goal,
        )
    )
    return SpecBundle(
        goal=GoalSpec(goal_id=goal_id, objective=goal, acceptance_criteria=(criteria,)),
        plan=PlanSpec(
            plan_id=f"plan-{goal_id}",
            goal_id=goal_id,
            nodes=(
                PlanNode(
                    node_id="step-1",
                    objective=goal,
                    expected_artifacts=target_paths,
                ),
            ),
        ),
        boundary=BoundarySpec(
            boundary_id=f"bnd-{goal_id}",
            goal_id=goal_id,
            fs_whitelist=target_paths,
            isolation=isolation or "auto",
        ),
        meta=MetaSpec.default(),
    )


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
    """Register `coding_repo`, exposing isolated Git worktree coding + test gating."""
    del identity
    resolved_roots = tuple(Path(r).resolve() for r in allowed_repo_roots)

    def _assert_repo_allowed(repo: Path) -> None:
        if not (repo / ".git").exists():
            raise ValueError(f"target is not a Git repository: {repo}")
        if resolved_roots and not any(_is_within(repo, allowed) for allowed in resolved_roots):
            raise ValueError(f"repository path is outside allowed_repo_roots: {repo}")

    def _handle_coding_repo(args: dict[str, Any]) -> ToolResult:
        repo = Path(str(args["repo_path"])).expanduser().resolve()
        _assert_repo_allowed(repo)
        goal = str(args["goal"]).strip()
        target_paths = tuple(str(p).strip() for p in args["target_paths"] if str(p).strip())
        test_command = str(args.get("test_command", "")).strip()
        plan_only = bool(args.get("plan_only", False))

        goal_id = new_id("dots_code")
        bundle = _build_bundle(
            goal_id=goal_id,
            goal=goal,
            target_paths=target_paths,
            test_command=test_command,
            isolation=isolation,
        )
        bundle.validate()
        spec_digest = bundle.digest()
        if plan_only:
            plan_payload = {
                "status": "PLANNED",
                "spec_digest": spec_digest,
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

        run_id = new_id("run")
        execution_id = new_id("exec")
        head_ref = _git(repo, ["symbolic-ref", "--quiet", "HEAD"], check=False)
        branch = head_ref.stdout.strip().removeprefix("refs/heads/") if head_ref.ok else ""
        if not branch:
            raise ValueError(f"repository must be on a branch before delivery: {repo}")
        driver_choice = DriverRegistry.default().select(bundle.boundary)

        ephemeral_wt_root = Path(tempfile.mkdtemp(prefix="daedalus-dots-wt-"))
        sandbox: GitSandbox | None = None
        notes: list[str] = []
        commits: list[str] = []
        promoted_commit = ""
        status = "FAILED"
        actual_driver = driver_choice.report.driver
        final_changed: tuple[str, ...] = ()
        try:
            sandbox = GitSandbox.create(repo_path=repo, run_root=ephemeral_wt_root, name=run_id)
            worker = worker_provider(repo, goal)
            ctx = WorkerContext(
                step_id=f"{run_id}:step-1",
                execution_id=execution_id,
                node=bundle.plan.nodes[0],
                bundle=bundle,
                base_commit=sandbox.base_commit,
                attempt=1,
            )
            outcome = worker.implement(sandbox, ctx)
            guard = BoundaryGuard(boundary=bundle.boundary, meta=bundle.meta)
            if not outcome.ok:
                notes.append(outcome.error or outcome.execution_log or "worker failed")
            else:
                diff = sandbox.diff()
                changed = tuple(sorted(set(diff.files) | set(diff.untracked)))
                decision = guard.check_paths(changed)
                if not changed:
                    notes.append("worker produced no file changes")
                elif not decision.allowed:
                    notes.append("boundary violation: " + "; ".join(decision.violations))
                elif test_command:
                    cmd = driver_choice.driver.run(
                        worktree=sandbox.worktree_path,
                        command=shlex.split(test_command),
                        timeout_sec=bundle.boundary.max_runtime_sec,
                        boundary=bundle.boundary,
                        environment={"PYTHONDONTWRITEBYTECODE": "1"},
                    )
                    if cmd.driver:
                        actual_driver = cmd.driver
                    if not cmd.ok:
                        notes.append(f"test_command failed ({cmd.exit_code}): {cmd.combined(800)}")
                    else:
                        post_diff = sandbox.diff()
                        post_changed = tuple(sorted(set(post_diff.files) | set(post_diff.untracked)))
                        post_decision = guard.check_paths(post_changed)
                        if not post_changed:
                            notes.append("test_command cleared all file changes")
                        elif not post_decision.allowed:
                            notes.append("post-test boundary violation: " + "; ".join(post_decision.violations))
                        else:
                            final_changed = post_changed
                            commit_sha = sandbox.commit(goal)
                            promoted_commit = sandbox.integrate(branch, goal)
                            commits.append(commit_sha)
                            status = "COMPLETED"
                else:
                    final_changed = changed
                    commit_sha = sandbox.commit(goal)
                    promoted_commit = sandbox.integrate(branch, goal)
                    commits.append(commit_sha)
                    status = "COMPLETED"

            receipt = {
                "run_id": run_id,
                "execution_id": execution_id,
                "spec_digest": spec_digest,
                "status": status,
                "promoted_commit": promoted_commit,
                "commits": commits,
                "changed_files": list(final_changed),
                "escalated_steps": [],
                "steps": [
                    {
                        "step_id": ctx.step_id,
                        "node_id": "step-1",
                        "state": "COMMITTED" if status == "COMPLETED" else "FAILED",
                    }
                ],
                "notes": notes,
                "isolation": actual_driver,
                "tokens_used": int(outcome.tokens_used),
            }
            ref = blob_store.put_json(receipt)
            store.append(
                aggregate_id=f"coding_repo:{run_id}",
                execution_id=execution_id,
                event_type="RunCompleted" if status == "COMPLETED" else "RunFailed",
                actor="coding_repo",
                payload={
                    "run_id": run_id,
                    "goal": goal[:240],
                    "target_paths": list(target_paths),
                    "changed_files": list(final_changed),
                    "spec_digest": spec_digest,
                    "receipt_blob_sha256": ref.sha256,
                    "status": status,
                    "promoted_commit": promoted_commit,
                    "isolation": actual_driver,
                    "tokens_used": int(outcome.tokens_used),
                    "notes": notes[:10],
                },
            )
            return ToolResult(
                call_id="",
                tool_name="coding_repo",
                ok=status == "COMPLETED",
                output=json.dumps(receipt, ensure_ascii=False),
                error="" if status == "COMPLETED" else f"coding_repo finished with {status}",
                blob_sha256=ref.sha256,
                extra={"run_id": run_id, "promoted_commit": promoted_commit},
            )
        finally:
            if sandbox is not None:
                try:
                    sandbox.remove()
                except Exception:  # noqa: BLE001
                    pass
            shutil.rmtree(ephemeral_wt_root, ignore_errors=True)

    registry.register(
        ToolSpec(
            name="coding_repo",
            description=(
                "Execute a verified code change inside a Git repository using isolated Git "
                "worktrees, boundary validation, test-command gating, and fast-forward delivery."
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


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
