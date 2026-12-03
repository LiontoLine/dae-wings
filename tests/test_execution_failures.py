"""Execution faults must preserve evidence, stop spend and never fake test success."""

import sys

import pytest

from daedalus.application.coding_worker import FileOp, ModelWorker
from daedalus.application.inspection import RepositoryInspector, safe_receipts
from daedalus.application.native_verifier import (
    evaluate_check,
    native_result,
    read_native_receipt,
    render_native_verifier,
)
from daedalus.infrastructure.git_sandbox import GitSandbox
from daedalus.model.base import TokenBudget
from tests.conftest import TARGET
from tests.test_agent_investigation import context_for
from tests.test_agentic_rag import Controller


@pytest.fixture
def box(git_repo, tmp_path):
    sandbox = GitSandbox.create(repo_path=git_repo, run_root=tmp_path / "trees", name="faults")
    try:
        yield sandbox
    finally:
        sandbox.remove()


def read(line=1):
    return {"tool": "read", "path": TARGET, "line": line, "gap": "inspect current implementation"}


def test_observation_io_failure_keeps_usage_and_completed_receipts_without_followup(box):
    model = Controller([{"action": "inspect", "requests": [read(), read(2)]}])
    budget = TokenBudget()
    observed = []
    inspector = RepositoryInspector()

    def observe(sandbox, context, request):
        observed.append(request)
        if len(observed) == 2:
            raise OSError("private diagnostic that must not be copied into a prompt")
        return inspector(sandbox, context, request)

    result = ModelWorker(model, budget=budget, inspection_context=observe).implement(
        box, context_for(box)
    )
    assert not result.ok and result.error == "execution_environment_unavailable"
    assert budget.calls == len(model.calls) == 1 and result.tokens_used == budget.run_used == 100
    assert len(safe_receipts(result.extra)) == 1
    assert "private diagnostic" not in result.execution_log and not box.changed_files()


def test_source_read_error_is_reported_before_any_model_spend(box, monkeypatch):
    def unreadable(*args):
        raise PermissionError("host-specific private diagnostic")

    monkeypatch.setattr(box, "read_file", unreadable)
    model = Controller([])
    result = ModelWorker(model).implement(box, context_for(box))
    assert not result.ok and result.error == "execution_environment_unavailable"
    assert not model.calls and "private diagnostic" not in result.execution_log


def test_diff_io_failure_after_edit_preserves_charged_usage(box, monkeypatch):
    model = Controller(
        [{"operations": [{"op": "write", "path": TARGET, "content": "# candidate\n"}]}]
    )

    def unavailable():
        raise PermissionError("private Git diagnostic")

    monkeypatch.setattr(box, "changed_files", unavailable)
    budget = TokenBudget()
    result = ModelWorker(model, budget=budget).implement(box, context_for(box))
    assert result.error == "execution_environment_unavailable" and not result.ok
    assert result.tokens_used == budget.run_used == 100 and len(model.calls) == 1
    assert "private Git diagnostic" not in result.execution_log


def test_stale_edit_feedback_supplies_relevant_current_symbol_without_applying_batch(box):
    source = "# unrelated preamble\n" * 1000 + "def needed(value):\n    return value + 3\n"
    box.write_file(TARGET, source)
    model = Controller(
        [
            {
                "operations": [
                    {"op": "write", "path": "new.py", "content": "must remain absent"},
                    {
                        "op": "replace",
                        "path": TARGET,
                        "old_text": "def needed(value):\n    return value + 1\n",
                        "new_text": "def needed(value):\n    return value + 2\n",
                    },
                ]
            }
        ]
    )
    # Only the normal writable path may be used by the model.
    from dataclasses import replace

    context = context_for(box)
    context = replace(
        context,
        bundle=replace(
            context.bundle,
            boundary=replace(context.bundle.boundary, fs_whitelist=(TARGET, "new.py")),
        ),
    )
    result = ModelWorker(model).implement(box, context)
    assert result.error == "invalid_edit_plan" and not box.exists("new.py")
    assert box.read_file(TARGET) == source
    assert "return value + 3" in result.execution_log and "needed" in result.execution_log
    assert len(result.execution_log) < 2600


def test_original_task_evaluation_distinguishes_exit_code_and_native_receipt_contracts(box):
    import shlex

    from daedalus.infrastructure.sandbox import DriverRegistry
    from tests.conftest import CORRECT_IMPLEMENTATION
    from tests.test_worker_checks import python_command

    box.write_file(TARGET, CORRECT_IMPLEMENTATION)
    context = context_for(box)
    driver = DriverRegistry.default().select(context.bundle.boundary).driver
    command = python_command(
        "import sys; sys.path.insert(0, 'src'); "
        "from example_project.textstats import average_word_length; "
        "assert average_word_length('aa bbbb') == 3.0; "
        "assert average_word_length('') == 0.0"
    )
    checked = driver.run(worktree=box.worktree_path, command=shlex.split(command),
                         timeout_sec=30, boundary=context.bundle.boundary)
    public = evaluate_check("verify_public.py", checked, require_native_receipt=False)
    original = evaluate_check("verify_original_issue.py", checked, require_native_receipt=True)
    assert public["passed"] and not original["passed"]
    assert not original["receipt"]["complete"]


@pytest.mark.parametrize(
    "project,summary,code,passed,complete",
    [
        ("django/django", "Ran 0 tests in 0.00s\n\nOK\n", 0, False, False),
        ("django/django", "Ran 2 tests in 0.00s\n\nOK (skipped=2)\n", 0, False, False),
        ("django/django", "Ran 2 tests in 0.00s\n\nFAILED (failures=1)\n", 1, False, True),
        ("django/django", "Ran 2 tests in 0.00s\n\nOK\nOK\n", 0, False, False),
        ("sympy/sympy", "===== tests finished: 0 passed =====\n", 0, False, False),
        ("sympy/sympy", "===== tests finished: 3 skipped =====\n", 0, False, False),
        ("sympy/sympy", "===== tests finished: 2 passed, 1 failed =====\n", 1, False, True),
        ("sympy/sympy", "===== tests finished: 2 passed, 1 exceptions =====\n", 0, False, True),
        (
            "sympy/sympy",
            "===== tests finished: 2 passed, 1 expected to fail =====\n",
            0,
            True,
            True,
        ),
    ],
)
def test_native_summaries_require_real_execution_and_consistent_outcome(
    project, summary, code, passed, complete
):
    result = native_result(summary, project, code)
    assert result["passed"] is passed and result["complete"] is complete


@pytest.mark.parametrize(
    "expected,followup,reason",
    [
        (2, None, "test_count_changed"),
        (1, [sys.executable, "-c", "raise SystemExit(9)"], "issue_reproduction_failed"),
    ],
)
def test_frozen_supervisor_enforces_selection_and_additional_issue_check(
    tmp_path, expected, followup, reason
):
    import subprocess

    (tmp_path / "native_tests.py").write_text(
        "import unittest\nclass Checks(unittest.TestCase):\n    def test_ok(self): pass\n"
    )
    supervisor = tmp_path / "verify.py"
    supervisor.write_text(
        render_native_verifier(
            [sys.executable, "-m", "unittest", "native_tests.Checks"],
            "django/django",
            expected_tests=expected,
            followup=followup,
        )
    )
    run = subprocess.run(
        [sys.executable, str(supervisor)], cwd=tmp_path, capture_output=True, text=True
    )
    receipt = read_native_receipt(run.stdout + run.stderr)
    assert run.returncode != 0 and not receipt["passed"] and receipt["complete"]
    assert receipt["reason"] == reason and receipt["executed"] == 1


@pytest.mark.parametrize("nested_launcher", [False, True])
def test_frozen_supervisor_executes_script_after_python_bytecode_flag(tmp_path, nested_launcher):
    import subprocess

    (tmp_path / "native_tests.py").write_text(
        "import unittest\n"
        "class Checks(unittest.TestCase):\n"
        "    def test_selected(self): self.assertEqual(3 * 7, 21)\n"
        "    def test_not_selected(self): self.fail('selection widened')\n"
        "if __name__ == '__main__': unittest.main()\n"
    )
    launcher = tmp_path / "launcher" if nested_launcher else tmp_path
    launcher.mkdir(exist_ok=True)
    supervisor = launcher / "verify.py"
    supervisor.write_text(render_native_verifier(
        [sys.executable, "-B", "native_tests.py", "Checks.test_selected"],
        "django/django", expected_tests=1,
    ))
    run = subprocess.run(
        [sys.executable, str(supervisor)], cwd=tmp_path, capture_output=True, text=True,
    )
    receipt = read_native_receipt(run.stdout + run.stderr)
    assert run.returncode == 0 and receipt["complete"] and receipt["passed"]
    assert receipt["executed"] == 1
