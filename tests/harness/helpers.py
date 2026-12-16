# ruff: noqa: RUF001
"""Shared deterministic fixtures & helpers for `tests/harness/`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.triggers import TriggerRunReceipt
from daedalus.model.base import Completion, Message, ModelClient


class ScriptedModel(ModelClient):
    """Unified deterministic zero-cost ModelClient for all harness acceptance tests."""

    name = "scripted-dots"

    def __init__(
        self,
        responses: list[dict[str, Any] | str | Exception | Completion] = (),  # type: ignore[assignment]
        *,
        model: str = "fake-dots-v1",
        tokens_per_turn: int = 200,
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
        on_call: Callable[[int, list[Message]], None] | None = None,
        default_response: dict[str, Any] | None = None,
        dict_calls: bool = False,
        gate: threading.Event | None = None,
        exhaust_fail: bool | None = None,
    ) -> None:
        self._responses = list(responses)
        self.model = model
        self._tokens = tokens_per_turn
        self._pt = prompt_tokens
        self._ct = completion_tokens
        self._on_call = on_call
        self._default = default_response or {"action": "final", "thought": "done", "answer": "all done"}
        self._dict_calls = dict_calls
        self._gate = gate
        self._exhaust_fail = (default_response is None and bool(responses)) if exhaust_fail is None else exhaust_fail
        self.calls: list[Any] = []
        self.max_tokens_seen: list[int] = []

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
    ) -> Completion:
        del temperature, response_format_json
        idx = len(self.calls)
        self.calls.append([{"role": m.role, "content": m.content} for m in messages] if self._dict_calls else list(messages))
        self.max_tokens_seen.append(max_tokens)
        if self._on_call is not None:
            self._on_call(idx, messages)
        if self._gate is not None and idx == 0:
            self._gate.wait(timeout=5.0)
        if self._responses:
            nxt = self._responses.pop(0)
        else:
            assert not self._exhaust_fail, "scripted model ran out of responses"
            nxt = self._default
        if isinstance(nxt, Exception):
            raise nxt
        if isinstance(nxt, Completion):
            return nxt
        text = nxt if isinstance(nxt, str) else json.dumps(nxt, ensure_ascii=False)
        pt = self._pt if self._pt is not None else self._tokens // 2
        ct = self._ct if self._ct is not None else self._tokens - pt
        return Completion(text=text, model=self.model, prompt_tokens=pt, completion_tokens=ct)


class DictScriptedModel(ScriptedModel):
    def __init__(self, responses: Sequence[Any] = (), *, exhaust_fail: bool = True, **kw: Any) -> None:
        super().__init__(list(responses), dict_calls=True, exhaust_fail=exhaust_fail, **kw)


class CountingScriptedModel(ScriptedModel):
    """Variant whose `.calls` is an int counter and pops responses (supporting `gate=`)."""

    def __init__(self, responses: Sequence[Any] = (), *, gate: threading.Event | None = None, delay_event: threading.Event | None = None, **kw: Any) -> None:
        super().__init__(list(responses), gate=(gate or delay_event), **kw)
        self.call_count = 0
        self.calls: Any = 0  # type: ignore[assignment]

    def complete(self, messages: list[Message], **kwargs: Any) -> Completion:
        del messages, kwargs
        self.calls = int(self.calls) + 1
        if self._gate is not None and self.calls == 1:
            self._gate.wait(timeout=5.0)
        if self._responses:
            nxt = self._responses.pop(0)
        else:
            assert not self._exhaust_fail, "scripted model ran out of responses"
            nxt = self._default
        if isinstance(nxt, Exception):
            raise nxt
        if isinstance(nxt, Completion):
            return nxt
        text = nxt if isinstance(nxt, str) else json.dumps(nxt, ensure_ascii=False)
        return Completion(text=text, model=self.model, prompt_tokens=20, completion_tokens=20)


def run_node(js_body: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def parse_sse_frames(raw: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    for block in raw.strip().split("\n\n"):
        if not block.strip() or block.strip().startswith(":"):
            continue
        frame: dict[str, Any] = {}
        for line in block.splitlines():
            if line.startswith("id:"):
                frame["id"] = int(line.split(":", 1)[1].strip())
            elif line.startswith("event:"):
                frame["event"] = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                frame["data"] = json.loads(line.split(":", 1)[1].strip())
        if frame:
            frames.append(frame)
    return frames


def upcoming_friday_shanghai() -> tuple[str, str]:
    tz_sh = ZoneInfo("Asia/Shanghai")
    today_sh = datetime.now(tz_sh).date()
    friday = today_sh + timedelta(days=(4 - today_sh.weekday()) % 7)
    friday_utc = datetime(friday.year, friday.month, friday.day, 17, 0, 0, tzinfo=tz_sh).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert friday_utc.endswith("T09:00:00Z")
    return friday.isoformat(), friday_utc


def init_real_git_repo(repo_dir: Path, commits: Sequence[tuple[str, str, str]]) -> list[str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Dae QA",
        "GIT_AUTHOR_EMAIL": "qa@daewings.local",
        "GIT_COMMITTER_NAME": "Dae QA",
        "GIT_COMMITTER_EMAIL": "qa@daewings.local",
    }
    for cmd in (["git", "init"], ["git", "config", "user.name", "Dae QA"], ["git", "config", "user.email", "qa@daewings.local"]):
        subprocess.run(cmd, cwd=str(repo_dir), check=True, capture_output=True, env=env)
    subjects: list[str] = []
    for rel_file, content, subject in commits:
        target = repo_dir / rel_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", rel_file], cwd=str(repo_dir), check=True, capture_output=True, env=env)
        subprocess.run(["git", "commit", "-m", subject], cwd=str(repo_dir), check=True, capture_output=True, env=env)
        subjects.append(subject)
    return subjects


def wait_for_trigger_run(
    rt: Any, trigger_id: str, *, predicate: Callable[[list[TriggerRunReceipt]], bool], timeout_sec: float = 8.0
) -> list[TriggerRunReceipt]:
    deadline = time.monotonic() + timeout_sec
    last_runs: list[TriggerRunReceipt] = []
    while time.monotonic() < deadline:
        last_runs = rt.triggers.list_runs(trigger_id=trigger_id)
        if predicate(last_runs):
            return last_runs
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for trigger {trigger_id} runs; last_runs={[r.to_dict() for r in last_runs]}")


def register_privileged_tool(rt: Any, *, name: str, executed_log: list[dict[str, Any]]) -> None:
    spec = ToolSpec(
        name=name,
        description=f"Privileged irreversible action {name}.",
        risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
        input_schema={"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]},
    )

    def _handler(arguments: dict[str, Any]) -> ToolResult:
        executed_log.append(dict(arguments))
        return ToolResult(call_id="", tool_name=name, ok=True, output=f"{name} executed: {arguments.get('summary', '')}")

    rt.register_tool_plugin(lambda reg, _m: reg.register(spec, _handler, replace_existing=True))
