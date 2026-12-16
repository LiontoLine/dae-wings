# ruff: noqa: RUF001
"""End-to-end chain verification across all 21 Dae-Wings capabilities & upgraded coding_repo."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from daedalus.application.coding_worker import FileOp, ScriptedWorker, build_model_worker
from daedalus.config import load_settings
from daedalus.harness.contracts import MissionConstraints, ToolCall, ToolResult
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.coding_repo import CodingExecutionRequest, register_coding_repo_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import TokenBudget
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel, parse_sse_frames


def test_all_21_wings_capabilities_chain_end_to_end(tmp_path: Path) -> None:
    """Walks through every user-facing Dae-Wings capability over real FastAPI ASGI + SQLite."""
    cfg = tmp_path / "daedalus.toml"
    ws = tmp_path / "ws"
    cfg.write_text(f'[workspace]\nroot = {json.dumps(str(ws))}\n', encoding="utf-8")
    settings = load_settings(cfg)
    src_text = "# 性能数据\n支付延迟降低 30%。\n"
    draft_body = f"# 本周进展\n- 支付延迟降低 30% [来源: sources/perf.md @{short_hash(sha256_text(src_text))}]。\n"

    model = ScriptedModel(
        responses=[
            {"action": "final", "thought": "ok", "answer": "已记住你在支付组。"},
            {"action": "final", "thought": "ok", "answer": "已更新到风控组。"},
            {"action": "final", "thought": "ok", "answer": "你现在在风控组。"},
            {
                "action": "tool_calls",
                "thought": "write weekly draft",
                "tool_calls": [{"tool_name": "fs_write", "arguments": {"path": "drafts/weekly.md", "content": draft_body}}],
            },
            {"action": "final", "thought": "done", "answer": "周报已生成 drafts/weekly.md。"},
        ]
    )
    app = create_app(settings)
    app.state.daedalus.build_model_client = lambda role="coder": model
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        remote_client = TestClient(app)
        assert remote_client.get("/wings/mascot-preview").status_code == 403
        assert remote_client.get("/wings/mobile-preview").status_code == 403
        # 1. All HTML pages including 3D mascot & mobile preview render HTTP 200 on loopback.
        for page in ("/", "/wings", "/dots", "/wings/nebula", "/wings/mascot-preview", "/wings/mobile-preview"):
            res = client.get(page)
            assert res.status_code == 200, f"{page} -> {res.status_code}"

        # 2. Chatbox multi-turn + memory extraction/evolution/question guard + Nebula API.
        m1 = client.post("/api/dots/missions", json={"objective": "端到端串测", "title": "串测主任务"}).json()["mission"]["mission_id"]
        assert client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我在支付组，以后汇报用要点清单。", "wait": True}).status_code == 200
        assert client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我现在在风控组。", "wait": True}).status_code == 200
        assert client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我在哪个组？", "wait": True}).status_code == 200
        mems = [m["content"] for m in client.get("/api/dots/memories").json()["memories"]]
        assert any("风控组" in x for x in mems) and not any("哪个组" in x for x in mems)
        neb = client.get("/api/dots/memories/nebula")
        assert neb.status_code == 200 and len(neb.json().get("nodes", [])) >= 1

        # 3. Source ingestion + local file write + file preview + delivery verification + SSE stream.
        assert client.post(f"/api/dots/missions/{m1}/sources", json={"files": [{"name": "perf.md", "content": src_text}]}).status_code == 201
        c4 = client.post(f"/api/dots/missions/{m1}/chat", json={"message": "请根据 sources/perf.md 整理本周周报到 drafts/weekly.md", "wait": True})
        assert c4.status_code == 200 and c4.json()["delivery"]["grade"] == "VERIFIED"
        assert client.get(f"/api/dots/missions/{m1}/file", params={"path": "drafts/weekly.md"}).json()["content"] == draft_body
        assert client.post(f"/api/dots/missions/{m1}/verify", json={"expected_files": ["drafts/weekly.md"]}).json()["verification"]["delivery_grade"] == "VERIFIED"
        sse = client.get(f"/api/dots/missions/{m1}/stream", params={"once": "true", "follow": "false"})
        assert sse.status_code == 200 and len(parse_sse_frames(sse.text)) >= 1

        # 4. Handoff crash recovery on an interrupted mission.
        m_crash = client.post("/api/dots/missions", json={"objective": "恢复串测", "title": "恢复串测"}).json()["mission"]["mission_id"]
        app.state.daedalus.dots.missions.start_session(m_crash, actor="owner")
        assert client.post(f"/api/dots/missions/{m_crash}/recover", json={"actor": "owner", "reason": "chain_check"}).status_code == 200

        # 5. Proactive cards + single-shot commitment + ICS + scheduled triggers + kill-switch.
        opps = client.get(
            "/api/dots/proactive/opportunities",
            params={"mission_id": m1, "user_text": "本周五下午四点前提交报名表，需要身份证复印件和一寸照片", "assistant_text": "好的"},
        )
        assert opps.status_code == 200
        cm = client.post(
            "/api/dots/commitments",
            json={"title": "提交报名表", "mission_id": m1, "due_at": "2026-12-18T08:00:00Z", "reminder_at": "2026-12-18T07:00:00Z", "checklist": ["身份证"]},
        ).json()["commitment"]
        ics = client.get(f"/api/dots/commitments/{cm['commitment_id']}/ics")
        assert ics.status_code == 200 and "BEGIN:VALARM" in ics.text
        assert client.get("/api/dots/triggers").status_code == 200
        assert client.get("/api/dots/kill-switch").status_code == 200

        # 6. Mobile share inbox + cross-mission mount + Android cross-app action lifecycle.
        sh = client.post(
            "/api/dots/mobile/share",
            json={"title": "成都攻略", "text": "宽窄巷子与熊猫基地", "source_app": "WeChat", "auto_process": False},
        ).json()["share"]
        assert client.get("/api/dots/shares").status_code == 200
        m2 = client.post("/api/dots/missions", json={"objective": "旅游", "title": "旅游"}).json()["mission"]["mission_id"]
        mounted = app.state.daedalus.dots.mount_shared_sources_to_mission(m2, [sh["share_id"]])
        assert len(mounted) == 1
        act = client.post(
            "/api/dots/mobile/actions",
            json={"device_id": "and_test_dev", "target_app": "WeChat", "action_kind": "tap_text", "payload": {"text": "发送"}, "reason": "chain"},
        ).json()["action"]
        aid = act["action_id"]
        assert client.post(f"/api/dots/mobile/actions/{aid}/approve", json={"approved_by": "owner"}).status_code == 200
        claimed = client.post("/api/dots/mobile/actions/claim", json={"device_id": "and_test_dev", "limit": 5}).json()["actions"]
        assert len(claimed) == 1 and claimed[0]["action_id"] == aid
        rep = client.post(
            f"/api/dots/mobile/actions/{aid}/result",
            json={"device_id": "and_test_dev", "claim_token": claimed[0]["claim_token"], "attempt_id": claimed[0]["attempt_id"], "ok": True, "result_summary": "sent"},
        )
        assert rep.status_code == 200

        # 7. Git radar, MCP connectors, multi-provider models, historical runs, metrics & alerts.
        for ep in (
            "/api/dots/work-brief",
            "/api/dots/digest",
            "/api/dots/connectors",
            "/api/model",
            "/api/model/catalog",
            "/api/model/template",
            "/api/model/export",
            "/api/history/runs",
            "/api/metrics",
            "/api/alerts",
            "/api/dots/coding-receipts",
        ):
            assert client.get(ep).status_code == 200, f"{ep} failed"


def test_coding_repo_failure_evidence_retry_diff_secret_scan_and_pluggable_backend(tmp_path: Path) -> None:
    """Verifies bounded failure-evidence retry, diff secret leak gate, and custom `CodingExecutionBackend`."""
    repo = tmp_path / "projects/retry_repo"
    repo.mkdir(parents=True)
    init_repo(repo)
    (repo / "calc.py").write_text("def mul(a, b):\n    return 0\n", encoding="utf-8")
    (repo / "check.py").write_text("from calc import mul\nassert mul(3, 4) == 12\n", encoding="utf-8")
    initial_commit(repo, "init")

    prompts_seen: list[str] = []

    def _on_call(_idx: int, msgs) -> None:
        prompts_seen.append(msgs[-1].content)

    # Attempt 1 writes buggy mul() -> test fails -> Attempt 2 gets previous_failure feedback & fixes it!
    retry_model = ScriptedModel(
        responses=[
            json.dumps({"summary": "buggy v1", "ops": [{"op": "write", "path": "calc.py", "content": "def mul(a, b):\n    return a + b\n"}]}),
            json.dumps({"summary": "fixed v2", "ops": [{"op": "write", "path": "calc.py", "content": "def mul(a, b):\n    return a * b\n"}]}),
        ],
        prompt_tokens=80,
        completion_tokens=40,
        on_call=_on_call,
    )
    blobs = ContentAddressedBlobStore(tmp_path / "blobs")
    reg = ToolRegistry()
    with EventStore(tmp_path / "events.db") as store:
        register_coding_repo_tool(
            reg,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: build_model_worker(retry_model, budget=TokenBudget(max_tokens_per_run=5000)),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        ex = ToolExecutor(reg, ActionPolicyEngine(), blob_store=blobs)
        res = ex.execute(
            ToolCall(
                call_id="retry-1",
                tool_name="coding_repo",
                arguments={"repo_path": str(repo), "goal": "Fix mul", "target_paths": ["calc.py"], "test_command": "python3 check.py", "max_attempts": 2},
            ),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert res.ok, res.output
        receipt = json.loads(res.output)
        assert receipt["attempts_used"] == 2 and receipt["tokens_used"] == 240
        assert len(prompts_seen) == 2 and "previous_failure" in prompts_seen[1]
        assert store.list_events_by_prefix("coding_repo:", limit=5)[0].payload["attempts_used"] == 2

        # Diff secret scan blocks committing leaked API key into main.
        head_before_leak = GitSandbox.main_commit(repo)
        leak_reg = ToolRegistry()
        register_coding_repo_tool(
            leak_reg,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(
                ops=(FileOp(op="write", path="calc.py", content='API_KEY = "sk-proj-1234567890abcdefghijklmnop"\n'),),
            ),
            allowed_repo_roots=(tmp_path / "projects",),
            isolation="host-process",
        )
        leak_res = ToolExecutor(leak_reg, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(call_id="leak-1", tool_name="coding_repo", arguments={"repo_path": str(repo), "goal": "leak", "target_paths": ["calc.py"]}),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert not leak_res.ok and "secret scan blocked commit" in leak_res.output
        assert GitSandbox.main_commit(repo) == head_before_leak

        # Pluggable CodingExecutionBackend (future external Daedalus DAG engine seam).
        seen_reqs: list[CodingExecutionRequest] = []

        class _ExternalEngineAdapter:
            def execute(self, request: CodingExecutionRequest) -> ToolResult:
                seen_reqs.append(request)
                return ToolResult(call_id="", tool_name="coding_repo", ok=True, output='{"status":"EXTERNAL_OK"}')

        ext_reg = ToolRegistry()
        register_coding_repo_tool(
            ext_reg,
            store=store,
            blob_store=blobs,
            worker_provider=lambda _r, _g: ScriptedWorker(),
            backend=_ExternalEngineAdapter(),
        )
        ext_res = ToolExecutor(ext_reg, ActionPolicyEngine(), blob_store=blobs).execute(
            ToolCall(call_id="ext-1", tool_name="coding_repo", arguments={"repo_path": str(repo), "goal": "complex DAG", "target_paths": ["calc.py"]}),
            constraints=MissionConstraints(allowed_tools=("coding_repo",)),
        )
        assert ext_res.ok and len(seen_reqs) == 1 and seen_reqs[0].goal == "complex DAG"
