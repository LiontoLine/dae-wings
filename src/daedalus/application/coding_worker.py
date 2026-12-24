"""Coding workers: bounded filesystem edit execution inside a GitSandbox worktree."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from daedalus.application.worker import WorkerContext, WorkerResult
from daedalus.domain.pathglob import matches_any, normalize_path
from daedalus.errors import BoundaryViolation, ModelBudgetExceeded, ModelError, ModelTimeout, ModelUnavailable
from daedalus.infrastructure.git_sandbox import GitSandbox
from daedalus.model.base import Message, TokenBudget, budgeted_completion
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, BoundaryGuard
from daedalus.security.outbound import assert_outbound_clean


@dataclass(frozen=True, slots=True)
class FileOp:
    """One declared filesystem operation inside a worktree."""

    op: str  # write | delete | replace
    path: str
    content: str = ""
    old_text: str = ""
    new_text: str = ""

    @staticmethod
    def from_dict(raw: dict[str, Any]) -> FileOp:
        if not isinstance(raw, dict):
            raise ValueError("each file operation must be an object")
        op = str(raw.get("op", "write")).lower()
        if op not in {"write", "delete", "replace"}:
            raise ValueError(f"unsupported file op {op!r}")
        path = str(raw.get("path", "")).strip()
        if not path:
            raise ValueError("file op requires a path")
        if op == "replace":
            old = raw.get("old_text")
            if old is None:
                old = raw.get("old")
            if old is None:
                old = raw.get("target")
            new = raw.get("new_text")
            if new is None:
                new = raw.get("new")
            if new is None:
                new = raw.get("replacement")
            if not isinstance(old, str) or not old or not isinstance(new, str):
                raise ValueError("replace requires nonempty old_text and string new_text")
            return FileOp(op=op, path=path, old_text=old, new_text=new)
        return FileOp(op=op, path=path, content=str(raw.get("content", "")))

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"op": self.op, "path": self.path}
        if self.op == "write":
            payload["content"] = self.content
        elif self.op == "replace":
            payload.update(old_text=self.old_text, new_text=self.new_text)
        return payload


def _regular_edit_path(sandbox: GitSandbox, path: str):
    """Model file edits and prompt reads cannot follow symlinks or escape the worktree."""
    try:
        resolved = sandbox.resolve_inside(path)
        relative = resolved.relative_to(sandbox.worktree_path.resolve()).as_posix()
    except Exception:  # noqa: BLE001 - untrusted path must not echo details
        raise BoundaryViolation("file path cannot be resolved inside the worktree") from None
    if relative != normalize_path(path):
        raise BoundaryViolation("model file operations and prompt reads cannot follow symlinks")
    if resolved.exists() and not resolved.is_file():
        raise BoundaryViolation("file operations require a regular file path")
    return resolved


class EditPlanMismatch(ValueError):
    """A retryable stale edit, with bounded metadata and no echoed model payload."""

    def __init__(self, path: str, matches: int, query: str):
        super().__init__("replace old_text must match exactly once in the current file")
        self.path, self.matches, self.query = path, matches, query[:4000]


class EditPlanNoChange(ValueError):
    """The complete proposed batch leaves current file contents unchanged."""


def apply_file_ops(
    sandbox: GitSandbox,
    ops: Sequence[FileOp],
    *,
    guard: BoundaryGuard | None = None,
    reject_no_change: bool = False,
) -> tuple[str, ...]:
    """Validate and apply file operations inside `sandbox` against `guard`."""
    touched: list[str] = []
    if guard is not None:
        decision = guard.check_paths([op.path for op in ops])
        if not decision.allowed:
            raise BoundaryViolation(
                "worker attempted operations outside the SPEC-03 boundary: " + "; ".join(decision.violations),
                violations=list(decision.violations),
            )
    prepared: dict[str, str | None] = {}
    original: dict[str, str | None] = {}
    for op in ops:
        resolved = _regular_edit_path(sandbox, op.path)
        path = normalize_path(op.path)
        if reject_no_change and path not in original:
            original[path] = sandbox.read_file(path) if resolved.is_file() else None
        if op.op == "write":
            prepared[path] = op.content
        elif op.op == "delete":
            prepared[path] = None
        elif op.op == "replace":
            if not isinstance(op.old_text, str) or not op.old_text or not isinstance(op.new_text, str):
                raise ValueError("replace requires nonempty old_text and string new_text")
            if path not in prepared:
                prepared[path] = original[path] if reject_no_change else sandbox.read_file(path) if resolved.is_file() else None
            before = prepared[path]
            if before is None or before.count(op.old_text) != 1:
                raise EditPlanMismatch(path, before.count(op.old_text) if before else 0, op.old_text)
            prepared[path] = before.replace(op.old_text, op.new_text, 1)
        else:
            raise ValueError("unsupported file operation")
        touched.append(op.path)
    if reject_no_change and all(content == original[path] for path, content in prepared.items()):
        raise EditPlanNoChange("no operation changes the current worktree")
    for path, content in prepared.items():
        if content is None:
            sandbox.delete_file(path)
        else:
            sandbox.write_file(path, content)
    return tuple(sorted(set(touched)))


def _apply_checked_ops(
    sandbox: GitSandbox,
    context: WorkerContext,
    ops: Sequence[FileOp],
    *,
    worker_id: str,
    summary: str,
    model: str = "",
    tokens_used: int = 0,
) -> WorkerResult:
    guard = BoundaryGuard(boundary=context.bundle.boundary, meta=context.bundle.meta)
    try:
        touched = apply_file_ops(sandbox, ops, guard=guard)
    except BoundaryViolation as error:
        return WorkerResult(
            ok=False,
            summary="worker refused by the boundary guard",
            execution_log=str(error.message),
            worker_id=worker_id,
            error=error.code,
            tokens_used=tokens_used,
            model=model,
            extra={"violations": list(error.context.get("violations", ()))},
        )
    except Exception as error:  # noqa: BLE001
        return WorkerResult(
            ok=False,
            summary="worker failed while applying operations",
            execution_log=f"{type(error).__name__}: {error}",
            worker_id=worker_id,
            error="worker_apply_failed",
            tokens_used=tokens_used,
            model=model,
        )
    return WorkerResult(
        ok=True,
        summary=summary,
        changed_files=touched,
        execution_log=f"applied {len(ops)} operation(s)",
        worker_id=worker_id,
        model=model,
        tokens_used=tokens_used,
    )


@dataclass
class ScriptedWorker:
    """Applies a fixed operation script. Deterministic and offline."""

    ops: tuple[FileOp, ...] = ()
    name: str = "scripted-worker"
    worker_id: str = "worker-scripted"
    summary: str = "applied the declared operation script"

    def implement(self, sandbox: GitSandbox, context: WorkerContext) -> WorkerResult:
        return _apply_checked_ops(
            sandbox,
            context,
            self.ops,
            worker_id=self.worker_id,
            summary=self.summary,
            model="scripted",
        )


_CODER_SYSTEM = (
    "You are a bounded coding worker. Return ONLY a single valid JSON object (no markdown fences) "
    "with keys 'summary' (string) and 'ops' (non-empty list of file operations). "
    "Each item in 'ops' MUST use one of these exact schemas:\n"
    '1. {"op": "replace", "path": "rel/file.py", "old_text": "exact unique text to match", "new_text": "replacement text"}\n'
    '2. {"op": "write", "path": "rel/file.py", "content": "full UTF-8 file content"}\n'
    '3. {"op": "delete", "path": "rel/file.py"}\n'
    "Only modify files permitted by 'writable_paths'. Any 'read_only_files' are strictly for context and MUST NOT be edited."
)


class ModelWorker:
    """Lightweight LLM coding worker emitting bounded `FileOp` edits inside `GitSandbox`."""

    def __init__(self, client: Any, *, budget: TokenBudget | None = None, name: str = "model-worker") -> None:
        self.client = client
        self.budget = budget or TokenBudget()
        self.name = name
        self.worker_id = f"worker-{getattr(client, 'model', 'model')}"

    def implement(self, sandbox: GitSandbox, context: WorkerContext) -> WorkerResult:
        desc = self.budget.describe()
        step_rem = max(0, int(desc["max_tokens_per_step"]) - int(desc["step_used"]) - int(desc["step_reserved"]))
        run_rem = max(0, int(desc["max_tokens_per_run"]) - int(desc["run_used"]) - int(desc["run_reserved"]))
        avail_tokens = min(step_rem, run_rem)
        if avail_tokens <= 128:
            return WorkerResult(
                ok=False,
                summary="insufficient token budget for coding worker",
                execution_log=f"remaining budget {avail_tokens} tokens is below minimum coding threshold",
                error="model_budget_exceeded",
                worker_id=self.worker_id,
                tokens_used=0,
            )
        feedback_text = context.revision_feedback[:2000] if context.revision_feedback else ""
        max_out_tokens = min(4096, max(64, avail_tokens // 3))
        prompt_token_cap = max(128, avail_tokens - max_out_tokens - 96)
        fixed_overhead_chars = len(_CODER_SYSTEM) + len(context.node.objective) + len(feedback_text) + 400
        total_snapshot_chars = min(48_000, max(0, prompt_token_cap * 3 - fixed_overhead_chars))

        existing_files: list[str] = []
        for rel in context.writable_paths[:8]:
            if any(ch in rel for ch in "*?[]"):
                continue
            try:
                p = _regular_edit_path(sandbox, rel)
                if p.is_file():
                    existing_files.append(rel)
            except BoundaryViolation:
                continue

        read_only_files: list[str] = []
        seen_writable = {normalize_path(p) for p in existing_files}
        for rel in context.read_only_paths[:8]:
            if any(ch in rel for ch in "*?[]"):
                continue
            norm_ro = normalize_path(rel)
            if not norm_ro or norm_ro in seen_writable or matches_any(ALWAYS_DENIED_PATHS, norm_ro, case_sensitive=False):
                continue
            try:
                p = _regular_edit_path(sandbox, rel)
                if p.is_file():
                    read_only_files.append(norm_ro)
                    seen_writable.add(norm_ro)
            except BoundaryViolation:
                continue

        snapshots: dict[str, str] = {}
        read_only_snapshots: dict[str, str] = {}
        writable_budget = int(total_snapshot_chars * 0.65) if (existing_files and read_only_files) else total_snapshot_chars
        ro_budget = max(0, total_snapshot_chars - writable_budget) if read_only_files else 0
        if existing_files and writable_budget > 0:
            per_file_cap = min(12_000, writable_budget // len(existing_files))
            if per_file_cap >= 64:
                for rel in existing_files:
                    snapshots[rel] = sandbox.read_file(rel)[:per_file_cap]
        if read_only_files and ro_budget > 0:
            per_ro_cap = min(8_000, ro_budget // len(read_only_files))
            if per_ro_cap >= 64:
                for rel in read_only_files:
                    read_only_snapshots[rel] = sandbox.read_file(rel)[:per_ro_cap]

        payload_in: dict[str, Any] = {
            "objective": context.node.objective,
            "attempt": context.attempt,
            "writable_paths": list(context.writable_paths),
            "current_files": snapshots,
        }
        if read_only_snapshots:
            payload_in["read_only_files"] = read_only_snapshots
        if context.test_command:
            payload_in["test_command"] = context.test_command
        if feedback_text:
            payload_in["previous_failure"] = feedback_text
        prompt = json.dumps(payload_in, ensure_ascii=False)
        assert_outbound_clean(prompt, where="coding_worker_prompt")
        messages = [Message(role="system", content=_CODER_SYSTEM), Message(role="user", content=prompt)]
        estimated_prompt_tokens = max(32, (len(_CODER_SYSTEM) + len(prompt)) // 3 + 32)
        if avail_tokens - estimated_prompt_tokens < 64:
            return WorkerResult(
                ok=False,
                summary="insufficient token budget for coding worker prompt",
                execution_log=f"estimated prompt {estimated_prompt_tokens} leaves <64 output tokens of {avail_tokens}",
                error="model_budget_exceeded",
                worker_id=self.worker_id,
                tokens_used=0,
            )
        max_out_tokens = min(max_out_tokens, avail_tokens - estimated_prompt_tokens)
        used_before = int(self.budget.run_used)
        try:
            response = budgeted_completion(
                self.client,
                messages,
                budget=self.budget,
                estimated=estimated_prompt_tokens + max_out_tokens,
                max_tokens=max_out_tokens,
                response_format_json=True,
            )
        except (ModelError, ModelBudgetExceeded, ModelTimeout, ModelUnavailable) as error:
            budget_delta = max(0, int(self.budget.run_used) - used_before)
            return WorkerResult(
                ok=False,
                summary="model call failed",
                execution_log=str(error),
                error=getattr(error, "code", "") or str(error),
                worker_id=self.worker_id,
                tokens_used=budget_delta,
            )
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", str(response.text or "").strip())
        if not raw.startswith("{"):
            match = re.search(r"\{.*\}", raw, re.DOTALL)
            if match:
                raw = match.group(0)
        budget_delta = max(0, int(self.budget.run_used) - used_before)
        reported_tokens = int(
            getattr(response, "total_tokens", 0)
            or (int(getattr(response, "prompt_tokens", 0) or 0) + int(getattr(response, "completion_tokens", 0) or 0))
        )
        tokens = budget_delta if budget_delta > 0 else reported_tokens
        try:
            payload = json.loads(raw)
            ops = [FileOp.from_dict(item) for item in payload.get("ops", ())]
        except Exception as error:  # noqa: BLE001
            return WorkerResult(
                ok=False,
                summary="invalid worker JSON response",
                execution_log=f"{type(error).__name__}: {error}",
                worker_id=self.worker_id,
                tokens_used=tokens,
                error="invalid_worker_payload",
            )
        return _apply_checked_ops(
            sandbox,
            context,
            ops,
            worker_id=self.worker_id,
            summary=str(payload.get("summary") or "applied model edits"),
            model=str(getattr(self.client, "model", "")),
            tokens_used=tokens,
        )


def build_model_worker(client: Any, *, budget: TokenBudget | None = None, **_ignored: Any) -> ModelWorker:
    """Build the lightweight `ModelWorker` used by `coding_repo`."""
    return ModelWorker(client, budget=budget)
