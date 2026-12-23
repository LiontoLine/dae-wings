"""Built-in specialist tool for bounded Git worktree coding + deterministic test gating."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from contextlib import nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from daedalus.application.identity import OwnerRegistry
from daedalus.application.worker import CodingWorker, WorkerContext
from daedalus.domain.ids import new_id
from daedalus.domain.pathglob import normalize_path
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
from daedalus.model.base import TokenBudget
from daedalus.security.boundary import BoundaryGuard
from daedalus.security.outbound import SecretInPayload, assert_outbound_clean

WorkerProvider = Callable[[Path, str], CodingWorker]


@dataclass(frozen=True, slots=True)
class CodingExecutionRequest:
    """Normalized request passed to any `CodingExecutionBackend` (local worktree or external Daedalus engine)."""

    repo_path: Path
    goal: str
    target_paths: tuple[str, ...]
    target_operations: tuple[tuple[str, str], ...] = ()
    context_paths: tuple[str, ...] = ()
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
    target_operations: tuple[tuple[str, str], ...] = (),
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
    op_invariants = tuple(f"target_op:{op}:{path}" for path, op in sorted(target_operations))
    return SpecBundle(
        goal=GoalSpec(
            goal_id=goal_id,
            objective=goal,
            invariants=op_invariants,
            acceptance_criteria=(criteria,),
        ),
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


def _validate_target_paths(target_paths: tuple[str, ...]) -> tuple[str, ...]:
    """Normalize target paths and fail closed on empty, absolute, or parent-escaping entries."""
    cleaned: list[str] = []
    for raw in target_paths:
        text = str(raw or "").strip()
        if not text:
            continue
        if text.startswith("/") or text.startswith("\\") or (len(text) >= 2 and text[1] == ":"):
            raise ValueError(f"target_paths must be repository-relative, got {text!r}")
        raw_parts = text.replace("\\", "/").split("/")
        if ".." in raw_parts:
            raise ValueError(f"target_paths contains unsafe traversal path {text!r}")
        norm = normalize_path(text)
        parts = Path(norm).parts
        if not norm or norm == "." or ".." in parts:
            raise ValueError(f"target_paths contains unsafe traversal path {text!r}")
        if norm not in cleaned:
            cleaned.append(norm)
    if not cleaned:
        raise ValueError("target_paths must include at least one non-empty relative path")
    return tuple(cleaned)


def _validate_context_paths(context_paths: tuple[str, ...]) -> tuple[str, ...]:
    """Normalize optional read-only context paths and fail closed on absolute or parent-escaping entries."""
    cleaned: list[str] = []
    for raw in context_paths:
        text = str(raw or "").strip()
        if not text:
            continue
        if text.startswith("/") or text.startswith("\\") or (len(text) >= 2 and text[1] == ":"):
            raise ValueError(f"context_paths must be repository-relative, got {text!r}")
        raw_parts = text.replace("\\", "/").split("/")
        if ".." in raw_parts:
            raise ValueError(f"context_paths contains unsafe traversal path {text!r}")
        norm = normalize_path(text)
        parts = Path(norm).parts
        if not norm or norm == "." or ".." in parts:
            raise ValueError(f"context_paths contains unsafe traversal path {text!r}")
        if norm not in cleaned:
            cleaned.append(norm)
    return tuple(cleaned)


_VALID_TARGET_OPERATIONS = frozenset({"create", "modify", "delete", "rename_from", "rename_to"})


def _validate_target_operations(raw_ops: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    """Validate explicit structured file operations (`P1.1`), replacing natural-language regex guessing."""
    cleaned: list[tuple[str, str]] = []
    seen: dict[str, str] = {}
    for raw_path, raw_op in raw_ops:
        path_text = str(raw_path or "").strip()
        op = str(raw_op or "").strip().lower()
        if op not in _VALID_TARGET_OPERATIONS:
            raise ValueError(f"unsupported target operation {raw_op!r}; expected one of {sorted(_VALID_TARGET_OPERATIONS)}")
        if not path_text or any(ch in path_text for ch in "*?[]"):
            raise ValueError(f"target_operations path must be a concrete repo-relative file path, got {path_text!r}")
        norm = _validate_target_paths((path_text,))[0]
        if norm in seen and seen[norm] != op:
            raise ValueError(f"conflicting target_operations for {norm!r}: {seen[norm]!r} vs {op!r}")
        if norm not in seen:
            seen[norm] = op
            cleaned.append((norm, op))
    return tuple(cleaned)


def _check_required_artifacts(
    worktree: Path,
    target_paths: tuple[str, ...],
    *,
    deleted_targets: set[str] | None = None,
    verify_git_index: bool = True,
) -> list[str]:
    """Ensure every concrete declared target file is staged in Git as a non-empty regular file (unless validly deleted)."""
    missing: list[str] = []
    deleted = deleted_targets or set()
    root = worktree.resolve()
    for rel in target_paths:
        if any(ch in rel for ch in "*?[]"):
            continue
        norm = normalize_path(rel)
        if norm in deleted:
            continue
        p = worktree / norm
        if p.is_symlink():
            missing.append(f"symlink target file not allowed: {norm}")
            continue
        try:
            p.resolve().relative_to(root)
        except ValueError:
            missing.append(f"target path escapes worktree: {norm}")
            continue
        if not p.is_file():
            missing.append(f"missing required target file: {norm}")
        elif p.stat().st_size == 0:
            missing.append(f"empty required target file: {norm}")
        elif verify_git_index:
            ls_res = _git(worktree, ["-c", "core.quotepath=false", "ls-files", "--cached", "--", norm], check=False)
            if not ls_res.ok or not ls_res.stdout.strip():
                missing.append(f"required target file is ignored or unstaged in git: {norm}")
    return missing


def _classify_committed_tree_changes(
    worktree: Path,
    commit_sha: str,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], dict[str, str]]:
    """Inspect the actual committed Git tree (`--raw --no-renames`) and fail closed on Git errors (`P1.2`).

    Returns `(created, modified, deleted, committed_modes)` where `committed_modes` maps each
    created/modified path to its 6-digit Git tree mode (e.g. `100644` or `100755`).
    """
    res = _git(
        worktree,
        ["-c", "core.quotepath=false", "diff-tree", "--no-commit-id", "--raw", "--no-renames", "-r", commit_sha],
        check=False,
    )
    if not res.ok:
        raise RuntimeError(f"git diff-tree failed for committed tree {commit_sha}: {res.stderr.strip() or 'non-zero exit'}")
    created: list[str] = []
    modified: list[str] = []
    deleted: list[str] = []
    modes: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "\t" not in line:
            continue
        meta_part, raw_name = line.split("\t", 1)
        tokens = meta_part.lstrip(":").split()
        if len(tokens) < 5:
            continue
        new_mode = tokens[1].strip()
        code = tokens[4].strip()
        raw_path = normalize_path(raw_name.strip())
        if not raw_path:
            continue
        if code == "A":
            created.append(raw_path)
            modes[raw_path] = new_mode
        elif code == "D":
            deleted.append(raw_path)
        else:
            modified.append(raw_path)
            modes[raw_path] = new_mode
    return tuple(sorted(set(created))), tuple(sorted(set(modified))), tuple(sorted(set(deleted))), modes


def _verify_target_operations_match_tree(
    target_operations: tuple[tuple[str, str], ...],
    *,
    created: tuple[str, ...],
    modified: tuple[str, ...],
    deleted: tuple[str, ...],
) -> list[str]:
    """Enforce exact 1:1 correspondence between every declared structured operation and actual Git tree changes (`P1.1`)."""
    created_set = set(created)
    modified_set = set(modified)
    deleted_set = set(deleted)
    violations: list[str] = []
    for path, op in target_operations:
        if op == "create":
            if path in modified_set:
                violations.append(f"operation mismatch for {path}: declared 'create' but overwrote existing file")
            elif path not in created_set:
                violations.append(f"operation mismatch for {path}: declared 'create' but file was not created")
        elif op == "modify":
            if path in created_set:
                violations.append(f"operation mismatch for {path}: declared 'modify' but created a brand-new file")
            elif path in deleted_set:
                violations.append(f"operation mismatch for {path}: declared 'modify' but file was deleted")
            elif path not in modified_set:
                violations.append(f"operation mismatch for {path}: declared 'modify' but file was not modified")
        elif op in {"delete", "rename_from"}:
            if path not in deleted_set:
                violations.append(f"operation mismatch for {path}: declared '{op}' but file was not deleted")
        elif op == "rename_to":
            if path in modified_set:
                violations.append(f"operation mismatch for {path}: declared 'rename_to' but overwrote existing file")
            elif path not in created_set:
                violations.append(f"operation mismatch for {path}: declared 'rename_to' but new file was not created")
    return violations


def _verify_committed_tree_matches_candidate(
    worktree: Path,
    commit_sha: str,
    expected_digests: dict[str, str],
    *,
    target_operations: tuple[tuple[str, str], ...] = (),
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Verify the actual committed Git tree matches verified bytes, file modes, and declared operations BEFORE promotion (`P1.1`/`P1.2`)."""
    created, modified, deleted, committed_modes = _classify_committed_tree_changes(worktree, commit_sha)
    committed_paths = set(created) | set(modified) | set(deleted)
    expected_paths = set(expected_digests.keys())
    if committed_paths != expected_paths:
        extra = sorted(committed_paths - expected_paths)
        missing = sorted(expected_paths - committed_paths)
        raise RuntimeError(
            f"committed git tree paths diverge from verified candidate (extra={extra}, missing={missing})"
        )
    for rel in deleted:
        if expected_digests.get(rel) != "<absent>":
            raise RuntimeError(f"committed tree deleted {rel!r} unexpectedly (expected live file)")
    for rel in (*created, *modified):
        proc = subprocess.run(
            ["git", "-C", str(worktree), "cat-file", "blob", f"{commit_sha}:{rel}"],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"failed to read committed blob {commit_sha}:{rel}: {err}")
        actual_sha = hashlib.sha256(proc.stdout).hexdigest()
        actual_sig = f"{committed_modes.get(rel, '100644')}:{actual_sha}"
        if expected_digests.get(rel) != actual_sig:
            raise RuntimeError(
                f"committed blob digest mismatch (mode/content) for {rel!r}: commit does not match verified candidate"
            )
    if target_operations:
        op_errors = _verify_target_operations_match_tree(
            target_operations,
            created=created,
            modified=modified,
            deleted=deleted,
        )
        if op_errors:
            raise RuntimeError("; ".join(op_errors))
    return created, modified, deleted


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
                compile(p.read_bytes(), rel, "exec")
            elif suffix == ".json":
                json.loads(p.read_text(encoding="utf-8-sig"))
            elif suffix == ".toml":
                tomllib.loads(p.read_text(encoding="utf-8-sig"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"syntax error in {rel}: {type(exc).__name__}: {exc}")
    return errors


def _snapshot_candidate_digests(worktree: Path, paths: tuple[str, ...]) -> dict[str, str]:
    """Hash exact bytes AND executable mode bit (`100644`/`100755`) of every candidate path."""
    digests: dict[str, str] = {}
    for rel in sorted(set(paths)):
        p = worktree / rel
        if p.is_symlink():
            digests[rel] = f"<symlink:{os.readlink(p)}>"
        elif p.is_file():
            mode = "100755" if (p.stat().st_mode & 0o111) else "100644"
            digests[rel] = f"{mode}:{hashlib.sha256(p.read_bytes()).hexdigest()}"
        else:
            digests[rel] = "<absent>"
    return digests


def _check_no_symlinks(worktree: Path, paths: tuple[str, ...]) -> list[str]:
    return [f"symlink not allowed in candidate diff: {rel}" for rel in paths if (worktree / rel).is_symlink()]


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
        safe_targets = _validate_target_paths(request.target_paths)
        safe_ops = _validate_target_operations(request.target_operations)
        safe_context_paths = _validate_context_paths(request.context_paths)
        allowed_delete_paths = {p for p, op in safe_ops if op in {"delete", "rename_from"}}
        required_op_paths = tuple(p for p, op in safe_ops if op in {"create", "modify", "rename_to"})
        goal_id = new_id("dots_code")
        bundle = _build_bundle(
            goal_id=goal_id,
            goal=request.goal,
            target_paths=safe_targets,
            target_operations=safe_ops,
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
        final_created: tuple[str, ...] = ()
        final_modified: tuple[str, ...] = ()
        final_deleted: tuple[str, ...] = ()
        total_tokens = 0
        max_attempts = max(1, min(int(request.max_attempts), 3))
        attempts_used = 0
        revision_feedback = ""
        guard = BoundaryGuard(boundary=bundle.boundary, meta=bundle.meta)
        if safe_ops:
            op_decision = guard.check_paths(tuple(p for p, _ in safe_ops))
            if not op_decision.allowed:
                raise ValueError("target_operations outside target_paths boundary: " + "; ".join(op_decision.violations))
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
                    read_only_paths=safe_context_paths,
                    test_command=request.test_command,
                )
                worker_budget = getattr(worker, "budget", None)
                scope_cm = worker_budget.step_scope(ctx.step_id, attempt) if isinstance(worker_budget, TokenBudget) else nullcontext()
                with scope_cm:
                    outcome = worker.implement(sandbox, ctx)
                total_tokens += int(outcome.tokens_used)
                if not outcome.ok:
                    detail = (outcome.execution_log or "").strip()
                    if outcome.error and detail and detail != outcome.error:
                        err = f"{outcome.error}: {detail[:1200]}"
                    else:
                        err = outcome.error or detail or "worker failed"
                    notes.append(f"attempt {attempt}: {err}")
                    revision_feedback = err
                    if outcome.error == "model_budget_exceeded":
                        break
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

                symlink_errors = _check_no_symlinks(sandbox.worktree_path, changed)
                if symlink_errors:
                    notes.append(f"attempt {attempt}: " + "; ".join(symlink_errors))
                    break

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

                actual_deleted = {
                    rel
                    for rel in diff.files
                    if not (sandbox.worktree_path / rel).exists()
                    and _git(sandbox.worktree_path, ["cat-file", "-e", f"{sandbox.base_commit}:{rel}"], check=False).ok
                }
                unauthorized_deletions = sorted(rel for rel in actual_deleted if rel not in allowed_delete_paths)
                if unauthorized_deletions:
                    msg = (
                        "unauthorized file deletion (must be explicitly declared as delete/rename_from "
                        "in target_operations): " + ", ".join(unauthorized_deletions)
                    )
                    notes.append(f"attempt {attempt}: {msg}")
                    revision_feedback = msg
                    continue

                required_targets = tuple(dict.fromkeys((*safe_targets, *required_op_paths)))
                artifact_errors = _check_required_artifacts(
                    sandbox.worktree_path,
                    required_targets,
                    deleted_targets=actual_deleted & allowed_delete_paths,
                    verify_git_index=True,
                )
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
                    cmd_decision = guard.check_command(request.test_command)
                    if not cmd_decision.allowed:
                        notes.append(f"attempt {attempt}: test_command blocked by boundary guard: " + "; ".join(cmd_decision.violations))
                        break
                    try:
                        argv = shlex.split(request.test_command)
                    except ValueError as exc:
                        notes.append(f"attempt {attempt}: invalid test_command syntax: {exc}")
                        break
                    if not argv:
                        notes.append(f"attempt {attempt}: empty test_command")
                        break
                    pre_test_digests = _snapshot_candidate_digests(sandbox.worktree_path, changed)
                    cmd = driver_choice.driver.run(
                        worktree=sandbox.worktree_path,
                        command=argv,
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
                    post_symlinks = _check_no_symlinks(sandbox.worktree_path, post_changed)
                    if post_symlinks:
                        notes.append(f"attempt {attempt}: " + "; ".join(post_symlinks))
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
                    pre_commit_digests = post_test_digests
                else:
                    final_changed = changed
                    pre_commit_digests = _snapshot_candidate_digests(sandbox.worktree_path, final_changed)

                commit_sha = sandbox.commit(request.goal)
                try:
                    final_created, final_modified, final_deleted = _verify_committed_tree_matches_candidate(
                        sandbox.worktree_path,
                        commit_sha,
                        pre_commit_digests,
                        target_operations=safe_ops,
                    )
                except RuntimeError as verify_err:
                    notes.append(f"attempt {attempt}: committed tree verification blocked promotion: {verify_err}")
                    break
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
                "created_files": list(final_created),
                "modified_files": list(final_modified),
                "deleted_files": list(final_deleted),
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
                with suppress(Exception):
                    sandbox.remove()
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
                "target_operations": [{"path": p, "operation": op} for p, op in request.target_operations],
                "context_paths": list(request.context_paths),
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
            event_type="RunCompleted" if status == "COMPLETED" else ("RunPlanned" if status == "PLANNED" else "RunFailed"),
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
        raw_ops = args.get("target_operations") or []
        parsed_ops = tuple(
            (str(item["path"]).strip(), str(item["operation"]).strip().lower())
            for item in raw_ops
            if isinstance(item, dict)
        )
        req = CodingExecutionRequest(
            repo_path=Path(str(args["repo_path"])),
            goal=str(args["goal"]).strip(),
            target_paths=tuple(str(p).strip() for p in args["target_paths"] if str(p).strip()),
            target_operations=parsed_ops,
            context_paths=tuple(str(p).strip() for p in (args.get("context_paths") or ()) if str(p).strip()),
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
                    "context_paths": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "description": (
                            "Optional read-only repo-relative files (e.g. tests or interfaces) "
                            "shown to the coding worker without granting write access."
                        ),
                    },
                    "target_operations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["path", "operation"],
                            "properties": {
                                "path": {"type": "string", "minLength": 1},
                                "operation": {
                                    "type": "string",
                                    "enum": ["create", "modify", "delete", "rename_from", "rename_to"],
                                },
                            },
                            "additionalProperties": False,
                        },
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
