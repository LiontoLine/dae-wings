"""Built-in specialist tool for bounded Git worktree coding + deterministic test gating."""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
import tempfile
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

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
from daedalus.security.outbound import SecretInPayload, assert_outbound_clean

WorkerProvider = Callable[[Path, str], CodingWorker]


@dataclass(frozen=True, slots=True)
class CodingExecutionRequest:
    """Normalized request passed to any `CodingExecutionBackend` (local worktree or external Daedalus engine)."""

    repo_path: Path
    goal: str
    target_paths: tuple[str, ...]
    test_command: str = ""
    plan_only: bool = False
    max_attempts: int = 2
    isolation: str = "auto"
    max_files_changed: int = 0
    max_diff_lines: int = 0
    max_lines_deleted: int = 0


class CodingExecutionBackend(Protocol):
    """Pluggable backend contract decoupling tool registration from local/external coding execution."""

    def execute(self, request: CodingExecutionRequest) -> ToolResult: ...


def _build_bundle(
    *,
    goal_id: str,
    goal: str,
    target_paths: tuple[str, ...],
    test_command: str,
    isolation: str,
    max_files_changed: int = 0,
    max_diff_lines: int = 0,
    max_lines_deleted: int = 0,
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
            max_files_changed=max(0, int(max_files_changed)),
            max_diff_lines=max(0, int(max_diff_lines)),
            max_lines_deleted=max(0, int(max_lines_deleted)),
        ),
        meta=MetaSpec.default(),
    )


def _check_diff_limits(diff: Any, changed_paths: tuple[str, ...], boundary: BoundarySpec) -> list[str]:
    violations: list[str] = []
    if boundary.max_files_changed > 0 and len(changed_paths) > boundary.max_files_changed:
        violations.append(f"changed {len(changed_paths)} files > max_files_changed ({boundary.max_files_changed})")
    if boundary.max_lines_deleted > 0 and diff.deletions > boundary.max_lines_deleted:
        violations.append(f"deleted {diff.deletions} lines > max_lines_deleted ({boundary.max_lines_deleted})")
    total_lines = diff.insertions + diff.deletions
    if boundary.max_diff_lines > 0 and total_lines > boundary.max_diff_lines:
        violations.append(f"diff {total_lines} lines > max_diff_lines ({boundary.max_diff_lines})")
    return violations


def _check_required_artifacts(worktree: Path, target_paths: tuple[str, ...]) -> list[str]:
    """Ensure every concrete declared target file exists as a non-empty regular file."""
    missing: list[str] = []
    for rel in target_paths:
        if any(ch in rel for ch in "*?[]"):
            continue
        p = worktree / rel
        if p.is_symlink() or not p.is_file():
            missing.append(f"missing required target file: {rel}")
        elif p.stat().st_size == 0:
            missing.append(f"empty required target file: {rel}")
    return missing


def _check_basic_syntax(worktree: Path, changed_paths: tuple[str, ...]) -> list[str]:
    """Deterministic zero-LLM syntax gate for Python, JSON, and TOML deliverables."""
    errors: list[str] = []
    for rel in changed_paths:
        p = worktree / rel
        if p.is_symlink() or not p.is_file():
            continue
        suffix = p.suffix.lower()
        try:
            if suffix == ".py":
                compile(p.read_text(encoding="utf-8"), rel, "exec")
            elif suffix == ".json":
                json.loads(p.read_text(encoding="utf-8"))
            elif suffix == ".toml":
                tomllib.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"syntax error in {rel}: {type(exc).__name__}: {exc}")
    return errors


def _snapshot_candidate_digests(worktree: Path, paths: tuple[str, ...]) -> dict[str, str]:
    """Hash exact bytes of every candidate path so post-test mutation cannot slip into promotion."""
    digests: dict[str, str] = {}
    for rel in sorted(set(paths)):
        p = worktree / rel
        if p.is_file() and not p.is_symlink():
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        else:
            digests[rel] = "<absent>"
    return digests


class LocalWorktreeCodingBackend:
    """Bounded local Git worktree backend with MetaSpec gating, diff secret scan, sandboxed tests, and retry."""

    def __init__(
        self,
        *,
        store: EventStore,
        blob_store: ContentAddressedBlobStore,
        worker_provider: WorkerProvider,
        allowed_repo_roots: tuple[Path, ...] = (),
        isolation: str = "auto",
    ) -> None:
        self._store = store
        self._blob_store = blob_store
        self._worker_provider = worker_provider
        self._resolved_roots = tuple(Path(r).resolve() for r in allowed_repo_roots)
        self._isolation = isolation

    def _assert_repo_allowed(self, repo: Path) -> None:
        if not (repo / ".git").exists():
            raise ValueError(f"target is not a Git repository: {repo}")
        if self._resolved_roots and not any(_is_within(repo, allowed) for allowed in self._resolved_roots):
            raise ValueError(f"repository path is outside allowed_repo_roots: {repo}")

    def execute(self, request: CodingExecutionRequest) -> ToolResult:
        repo = request.repo_path.expanduser().resolve()
        self._assert_repo_allowed(repo)
        goal_id = new_id("dots_code")
        bundle = _build_bundle(
            goal_id=goal_id,
            goal=request.goal,
            target_paths=request.target_paths,
            test_command=request.test_command,
            isolation=request.isolation or self._isolation,
            max_files_changed=request.max_files_changed,
            max_diff_lines=request.max_diff_lines,
            max_lines_deleted=request.max_lines_deleted,
        )
        bundle.validate()
        spec_digest = bundle.digest()
        if request.plan_only:
            plan_payload = {
                "status": "PLANNED",
                "spec_digest": spec_digest,
                "nodes": [n.node_id for n in bundle.plan.nodes],
                "writable_paths": list(bundle.boundary.fs_whitelist),
            }
            ref = self._blob_store.put_json(plan_payload)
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
        total_tokens = 0
        max_attempts = max(1, min(int(request.max_attempts), 3))
        attempts_used = 0
        revision_feedback = ""
        guard = BoundaryGuard(boundary=bundle.boundary, meta=bundle.meta)
        try:
            sandbox = GitSandbox.create(repo_path=repo, run_root=ephemeral_wt_root, name=run_id)
            worker = self._worker_provider(repo, request.goal)
            for attempt in range(1, max_attempts + 1):
                attempts_used = attempt
                if attempt > 1:
                    sandbox.reset_hard()
                ctx = WorkerContext(
                    step_id=f"{run_id}:step-1",
                    execution_id=execution_id,
                    node=bundle.plan.nodes[0],
                    bundle=bundle,
                    base_commit=sandbox.base_commit,
                    attempt=attempt,
                    revision_feedback=revision_feedback,
                )
                outcome = worker.implement(sandbox, ctx)
                total_tokens += int(outcome.tokens_used)
                if not outcome.ok:
                    err = outcome.error or outcome.execution_log or "worker failed"
                    notes.append(f"attempt {attempt}: {err}")
                    revision_feedback = err
                    continue

                diff = sandbox.diff()
                changed = tuple(sorted(set(diff.files) | set(diff.untracked)))
                decision = guard.check_paths(changed)
                if not changed:
                    msg = "worker produced no file changes"
                    notes.append(f"attempt {attempt}: {msg}")
                    revision_feedback = msg
                    continue
                if not decision.allowed:
                    msg = "boundary violation: " + "; ".join(decision.violations)
                    notes.append(f"attempt {attempt}: {msg}")
                    revision_feedback = msg
                    break  # Boundary/MetaSpec violation fails closed without retry.

                size_violations = _check_diff_limits(diff, changed, bundle.boundary)
                if size_violations:
                    msg = "diff budget violation: " + "; ".join(size_violations)
                    notes.append(f"attempt {attempt}: {msg}")
                    revision_feedback = msg
                    break

                try:
                    assert_outbound_clean(diff.patch, where="coding_repo_diff")
                except SecretInPayload as leak:
                    notes.append(f"attempt {attempt}: diff secret scan blocked commit: {leak.message}")
                    break  # Credential leak fails closed without retry.

                artifact_errors = _check_required_artifacts(sandbox.worktree_path, request.target_paths)
                if artifact_errors:
                    msg = "required artifacts incomplete: " + "; ".join(artifact_errors)
                    notes.append(f"attempt {attempt}: {msg}")
                    revision_feedback = msg
                    continue

                syntax_errors = _check_basic_syntax(sandbox.worktree_path, changed)
                if syntax_errors:
                    msg = "syntax check failed: " + "; ".join(syntax_errors)
                    notes.append(f"attempt {attempt}: {msg}")
                    revision_feedback = msg
                    continue

                if request.test_command:
                    pre_test_digests = _snapshot_candidate_digests(sandbox.worktree_path, changed)
                    cmd = driver_choice.driver.run(
                        worktree=sandbox.worktree_path,
                        command=shlex.split(request.test_command),
                        timeout_sec=bundle.boundary.max_runtime_sec,
                        boundary=bundle.boundary,
                        environment={"PYTHONDONTWRITEBYTECODE": "1"},
                    )
                    if cmd.driver:
                        actual_driver = cmd.driver
                    if not cmd.ok:
                        msg = f"test_command failed ({cmd.exit_code}): {cmd.combined(800)}"
                        notes.append(f"attempt {attempt}: {msg}")
                        revision_feedback = msg
                        continue
                    post_diff = sandbox.diff()
                    post_changed = tuple(sorted(set(post_diff.files) | set(post_diff.untracked)))
                    post_decision = guard.check_paths(post_changed)
                    if not post_changed:
                        notes.append(f"attempt {attempt}: test_command cleared all file changes")
                        break
                    if not post_decision.allowed:
                        notes.append(f"attempt {attempt}: post-test boundary violation: " + "; ".join(post_decision.violations))
                        break
                    post_size_violations = _check_diff_limits(post_diff, post_changed, bundle.boundary)
                    if post_size_violations:
                        notes.append(f"attempt {attempt}: post-test diff budget violation: " + "; ".join(post_size_violations))
                        break
                    post_test_digests = _snapshot_candidate_digests(sandbox.worktree_path, post_changed)
                    if post_test_digests != pre_test_digests:
                        mutated = sorted(
                            k
                            for k in (set(pre_test_digests) | set(post_test_digests))
                            if pre_test_digests.get(k) != post_test_digests.get(k)
                        )
                        notes.append(
                            f"attempt {attempt}: candidate mutated during test_command ({', '.join(mutated)}); refusing unverified promotion"
                        )
                        break
                    try:
                        assert_outbound_clean(post_diff.patch, where="coding_repo_post_test_diff")
                    except SecretInPayload as leak:
                        notes.append(f"attempt {attempt}: post-test diff secret scan blocked commit: {leak.message}")
                        break
                    final_changed = post_changed
                else:
                    final_changed = changed

                commit_sha = sandbox.commit(request.goal)
                promoted_commit = sandbox.integrate(branch, request.goal)
                commits.append(commit_sha)
                status = "COMPLETED"
                break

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
                        "step_id": f"{run_id}:step-1",
                        "node_id": "step-1",
                        "state": "COMMITTED" if status == "COMPLETED" else "FAILED",
                        "attempts": attempts_used,
                    }
                ],
                "notes": notes,
                "isolation": actual_driver,
                "tokens_used": total_tokens,
                "attempts_used": attempts_used,
            }
            ref = self._blob_store.put_json(receipt)
            self._store.append(
                aggregate_id=f"coding_repo:{run_id}",
                execution_id=execution_id,
                event_type="RunCompleted" if status == "COMPLETED" else "RunFailed",
                actor="coding_repo",
                payload={
                    "run_id": run_id,
                    "goal": request.goal[:240],
                    "target_paths": list(request.target_paths),
                    "changed_files": list(final_changed),
                    "spec_digest": spec_digest,
                    "receipt_blob_sha256": ref.sha256,
                    "status": status,
                    "promoted_commit": promoted_commit,
                    "isolation": actual_driver,
                    "tokens_used": total_tokens,
                    "attempts_used": attempts_used,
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


class RemoteDaedalusCodingBackend:
    """HTTP adapter routing complex engineering goals to a standalone external Daedalus engine (Audit §9)."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        store: EventStore,
        blob_store: ContentAddressedBlobStore,
        allowed_domains: tuple[str, ...] = (),
        allow_loopback: bool = False,
        timeout_sec: float = 120.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._endpoint_url = endpoint_url.strip()
        self._store = store
        self._blob_store = blob_store
        self._allowed_domains = allowed_domains
        self._allow_loopback = allow_loopback
        self._timeout_sec = max(1.0, float(timeout_sec))
        self._headers = dict(headers or {})

    def execute(self, request: CodingExecutionRequest) -> ToolResult:
        import urllib.request

        from daedalus.security.egress import check_egress

        decision = check_egress(
            self._endpoint_url,
            method="POST",
            allowed_domains=self._allowed_domains,
            allowed_methods=("POST",),
            allow_loopback=self._allow_loopback,
        )
        if not decision.allowed:
            raise ValueError(f"remote coding backend blocked by egress policy: {decision.reason}")
        body = json.dumps(
            {
                "repo_path": str(request.repo_path.expanduser().resolve()),
                "goal": request.goal,
                "target_paths": list(request.target_paths),
                "test_command": request.test_command,
                "plan_only": request.plan_only,
                "max_attempts": request.max_attempts,
                "isolation": request.isolation,
                "max_files_changed": request.max_files_changed,
                "max_diff_lines": request.max_diff_lines,
                "max_lines_deleted": request.max_lines_deleted,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            self._endpoint_url,
            data=body,
            headers={"Content-Type": "application/json", **self._headers},
            method="POST",
        )
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=self._timeout_sec) as resp:
            receipt = json.loads(resp.read(1_000_000).decode("utf-8"))
        run_id = str(receipt.get("run_id") or new_id("run"))
        execution_id = str(receipt.get("execution_id") or new_id("exec"))
        status = str(receipt.get("status") or "FAILED").upper()
        ref = self._blob_store.put_json(receipt)
        self._store.append(
            aggregate_id=f"coding_repo:{run_id}",
            execution_id=execution_id,
            event_type="RunCompleted" if status == "COMPLETED" else "RunFailed",
            actor="coding_repo_remote",
            payload={
                "run_id": run_id,
                "goal": request.goal[:240],
                "target_paths": list(request.target_paths),
                "receipt_blob_sha256": ref.sha256,
                "status": status,
                "promoted_commit": str(receipt.get("promoted_commit") or ""),
                "isolation": str(receipt.get("isolation") or "remote-daedalus"),
            },
        )
        return ToolResult(
            call_id="",
            tool_name="coding_repo",
            ok=status in {"COMPLETED", "PLANNED"},
            output=json.dumps(receipt, ensure_ascii=False),
            error="" if status in {"COMPLETED", "PLANNED"} else f"remote coding_repo finished with {status}",
            blob_sha256=ref.sha256,
            extra={"run_id": run_id, "promoted_commit": str(receipt.get("promoted_commit") or "")},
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
    backend: CodingExecutionBackend | None = None,
) -> None:
    """Register `coding_repo`, routing to `LocalWorktreeCodingBackend` or a custom `CodingExecutionBackend`."""
    del identity
    executor = backend or LocalWorktreeCodingBackend(
        store=store,
        blob_store=blob_store,
        worker_provider=worker_provider,
        allowed_repo_roots=allowed_repo_roots,
        isolation=isolation,
    )

    def _handle_coding_repo(args: dict[str, Any]) -> ToolResult:
        req = CodingExecutionRequest(
            repo_path=Path(str(args["repo_path"])),
            goal=str(args["goal"]).strip(),
            target_paths=tuple(str(p).strip() for p in args["target_paths"] if str(p).strip()),
            test_command=str(args.get("test_command", "")).strip(),
            plan_only=bool(args.get("plan_only", False)),
            max_attempts=int(args.get("max_attempts", 2) or 2),
            isolation=isolation,
            max_files_changed=int(args.get("max_files_changed", 0) or 0),
            max_diff_lines=int(args.get("max_diff_lines", 0) or 0),
            max_lines_deleted=int(args.get("max_lines_deleted", 0) or 0),
        )
        return executor.execute(req)

    registry.register(
        ToolSpec(
            name="coding_repo",
            description=(
                "Execute a verified code change inside a Git repository using isolated Git "
                "worktrees, MetaSpec boundary validation, diff secret scanning, sandboxed tests, "
                "failure-evidence retry, and fast-forward delivery."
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
                    "max_attempts": {"type": "integer", "minimum": 1, "maximum": 3},
                    "max_files_changed": {"type": "integer", "minimum": 0},
                    "max_diff_lines": {"type": "integer", "minimum": 0},
                    "max_lines_deleted": {"type": "integer", "minimum": 0},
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
