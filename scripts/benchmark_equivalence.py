#!/usr/bin/env python3
# ruff: noqa: RUF001
"""Deterministic equivalence benchmark comparing a Git baseline (e.g. `c97cb9c`) vs current HEAD."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from daedalus.application.coding_worker import FileOp, ScriptedWorker
from daedalus.config import load_settings
from daedalus.harness.contracts import ActionRiskLevel, MissionConstraints, ToolCall, ToolSpec
from daedalus.harness.evidence import sha256_text, short_hash
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message, ModelClient
from daedalus.service.app import create_app


class _ExactModel(ModelClient):
    name = "exact-benchmark"
    model = "bench-v1"

    def __init__(self, responses: list[dict]) -> None:
        self._responses = list(responses)
        self.calls = 0

    def complete(self, messages: list[Message], *, temperature=0.0, max_tokens=4096, response_format_json=False) -> Completion:
        del messages, temperature, max_tokens, response_format_json
        assert self._responses, "unexpected extra model call in equivalence benchmark"
        self.calls += 1
        return Completion(
            text=json.dumps(self._responses.pop(0), ensure_ascii=False),
            model=self.model,
            prompt_tokens=100,
            completion_tokens=50,
        )


def run_benchmark() -> dict:
    """Execute 8 deterministic business scenarios and return comparable structured metrics."""
    with tempfile.TemporaryDirectory(prefix="dae-bench-") as td:
        root = Path(td)
        cfg = root / "daedalus.toml"
        cfg.write_text(f'[workspace]\nroot = {json.dumps(str(root / "ws"))}\n', encoding="utf-8")
        settings = load_settings(cfg)
        src_text = "# 性能数据\n支付延迟降低 30%。\n"
        draft_body = f"# 本周进展\n- 支付延迟降低 30% [来源: sources/perf.md @{short_hash(sha256_text(src_text))}]。\n"

        model = _ExactModel(
            [
                {"action": "final", "thought": "ack", "answer": "已记住你在支付组。"},
                {"action": "final", "thought": "ack", "answer": "已更新到风控组。"},
                {"action": "final", "thought": "answer", "answer": "你在风控组。"},
                {
                    "action": "tool_calls",
                    "thought": "write weekly draft",
                    "tool_calls": [{"tool_name": "fs_write", "arguments": {"path": "drafts/weekly.md", "content": draft_body}}],
                },
                {"action": "final", "thought": "done", "answer": "已生成周报 drafts/weekly.md。"},
            ]
        )

        app = create_app(settings)
        app.state.daedalus.build_model_client = lambda role="coder": model
        with TestClient(app) as client:
            # 1. Multi-turn chat + memory extraction/evolution/question guard
            m1 = client.post("/api/dots/missions", json={"objective": "工作协同", "title": "工作协同"}).json()["mission"]["mission_id"]
            c1 = client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我在支付组，以后周报请按要点列清单。", "wait": True})
            c2 = client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我现在在风控组。", "wait": True})
            c3 = client.post(f"/api/dots/missions/{m1}/chat", json={"message": "我在哪个组？", "wait": True})
            mems = [m["content"] for m in client.get("/api/dots/memories").json().get("memories", [])]

            # 2. Source upload + fs_write + preview + auto & manual VERIFIED delivery
            ing = client.post(f"/api/dots/missions/{m1}/sources", json={"files": [{"name": "perf.md", "content": src_text}]})
            c4 = client.post(
                f"/api/dots/missions/{m1}/chat",
                json={"message": "请根据 sources/perf.md 整理本周周报到 drafts/weekly.md", "wait": True},
            )
            c4j = c4.json()
            prev = client.get(f"/api/dots/missions/{m1}/file", params={"path": "drafts/weekly.md"}).json()
            ver = client.post(f"/api/dots/missions/{m1}/verify", json={"expected_files": ["drafts/weekly.md"]}).json()

            # 3. Proactive opportunity detection + commitment + ICS VALARM
            opps = client.get(
                "/api/dots/proactive/opportunities",
                params={"mission_id": m1, "message": "下周五下午四点前提交报名表，需要身份证复印件和一寸照片", "answer": "好的"},
            ).json()
            opps_list = opps.get("opportunities", [])
            opp_kinds = sorted({str(o.get("action_type") or "") for o in opps_list})
            opp_blob = json.dumps(opps_list, ensure_ascii=False)
            assert {"create_reminder", "create_checklist"} <= set(opp_kinds), f"expected real deadline+checklist opportunities, got {opps_list}"
            assert ("报名表" in opp_blob) and ("身份证" in opp_blob), f"opportunity did not parse user text: {opps_list}"
            from datetime import UTC, datetime, timedelta

            future_due = (datetime.now(UTC) + timedelta(days=5)).replace(hour=8, minute=0, second=0, microsecond=0)
            future_rem = future_due - timedelta(hours=1)
            cm = client.post(
                "/api/dots/commitments",
                json={
                    "title": "提交报名表",
                    "mission_id": m1,
                    "due_at": future_due.isoformat().replace("+00:00", "Z"),
                    "reminder_at": future_rem.isoformat().replace("+00:00", "Z"),
                    "checklist": ["身份证", "照片"],
                },
            ).json()["commitment"]
            ics_res = client.get(f"/api/dots/commitments/{cm['commitment_id']}/ics")

            # 4. Scheduled trigger registration + kill-switch toggle
            tr_res = client.post(
                "/api/dots/triggers",
                json={"mission_id": m1, "kind": "interval", "schedule_or_pattern": "3600", "enabled": True, "name": "基准巡检"},
            )
            ks_on = client.post("/api/dots/kill-switch", json={"active": True, "actor": "owner", "reason": "bench"})
            ks_off = client.post("/api/dots/kill-switch", json={"active": False, "actor": "owner", "reason": "bench"})

            # 5. Interrupted mission crash recovery
            m_crash = client.post("/api/dots/missions", json={"objective": "崩溃恢复", "title": "崩溃恢复"}).json()["mission"]["mission_id"]
            app.state.daedalus.dots.missions.start_session(m_crash, actor="owner")
            rec = client.post(f"/api/dots/missions/{m_crash}/recover", json={"actor": "owner", "reason": "bench_recover"})

            # 6. Outbox approval lifecycle (prepare -> reject)
            prep = app.state.daedalus.dots.outbox.prepare(
                ToolCall(call_id="bench-out-1", tool_name="webhook_send", arguments={"url": "https://example.com/hook"}),
                ToolSpec(name="webhook_send", description="hook", risk_level=ActionRiskLevel.EXTERNAL_MUTATING, input_schema={"type": "object"}),
                mission_id=m_crash,
                session_id="sess-bench-outbox",
                turn=1,
                tainted_context=False,
                require_approval=True,
            )
            rej = client.post(f"/api/dots/approvals/{prep.record.outbox_id}/reject", json={"rejected_by": "owner", "reason": "bench"})

            # 7. Mobile share ingest + cross-mission read-only mount
            sh = client.post(
                "/api/dots/mobile/share",
                json={"title": "成都旅游攻略", "text": "宽窄巷子与熊猫基地", "source_app": "WeChat", "auto_chat": False},
            ).json()["share"]
            assert sh.get("processing_status") == "saved", f"auto_chat=False must stay saved, got {sh}"
            shares_listed = client.get("/api/dots/shares").json().get("shares", [])
            assert any(item.get("share_id") == sh["share_id"] for item in shares_listed)
            m2 = client.post("/api/dots/missions", json={"objective": "旅游规划", "title": "旅游规划"}).json()["mission"]["mission_id"]
            mounted = app.state.daedalus.dots.mount_shared_sources_to_mission(m2, [sh["share_id"]])
            m2_sources = client.get(f"/api/dots/missions/{m2}/sources").json().get("sources", [])

        # 8. coding_repo worktree edit + test gate + Git fast-forward delivery
        repo = root / "projects/demo"
        repo.mkdir(parents=True)
        init_repo(repo)
        (repo / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
        (repo / "check.py").write_text("from calc import add\nassert add(2, 3) == 5\n", encoding="utf-8")
        initial_commit(repo, "init")
        head0 = GitSandbox.main_commit(repo)
        blobs = ContentAddressedBlobStore(root / "blobs")
        treg = ToolRegistry()
        with EventStore(root / "code.db") as cstore:
            register_coding_repo_tool(
                treg,
                store=cstore,
                blob_store=blobs,
                worker_provider=lambda _r, _g: ScriptedWorker(
                    ops=(FileOp(op="write", path="calc.py", content="def add(a, b):\n    return a + b\n"),)
                ),
                allowed_repo_roots=(root / "projects",),
                isolation="host-process",
            )
            cres = ToolExecutor(treg, ActionPolicyEngine(), blob_store=blobs).execute(
                ToolCall(
                    call_id="cr-bench",
                    tool_name="coding_repo",
                    arguments={"repo_path": str(repo), "goal": "Fix add", "target_paths": ["calc.py"], "test_command": "python3 check.py"},
                ),
                constraints=MissionConstraints(allowed_tools=("coding_repo",)),
            )
        head1 = GitSandbox.main_commit(repo)

        metrics = {
            "evaluation_scope": "deterministic_offline_pipeline",
            "http_statuses": [c1.status_code, c2.status_code, c3.status_code, ing.status_code, c4.status_code, ics_res.status_code],
            "model_calls": model.calls,
            "c4_tokens_used": c4j.get("result", {}).get("tokens_used"),
            "c4_tools_succeeded": c4j.get("result", {}).get("tools_succeeded"),
            "c4_delivery_grade": c4j.get("delivery", {}).get("grade"),
            "manual_verify_grade": ver.get("verification", {}).get("delivery_grade"),
            "active_memory_count": len(mems),
            "has_risk_control_memory": any("风控组" in x for x in mems),
            "question_polluted_memory": any("哪个组" in x for x in mems),
            "draft_content_match": (prev.get("content") or prev.get("file", {}).get("content")) == draft_body,
            "proactive_opp_count": len(opps_list),
            "proactive_action_kinds": opp_kinds,
            "proactive_parsed_deadline_or_checklist": ("报名表" in opp_blob) or ("身份证" in opp_blob),
            "commitment_checklist_len": len(cm.get("checklist", [])),
            "ics_has_valarm": "BEGIN:VALARM" in ics_res.text and "SUMMARY:提交报名表" in ics_res.text,
            "trigger_created": tr_res.status_code in (200, 201),
            "kill_switch_toggled": ks_on.status_code == 200 and ks_off.status_code == 200,
            "crash_recovered": rec.status_code == 200,
            "approval_rejected": rej.status_code == 200,
            "share_processing_status": sh.get("processing_status"),
            "share_mounted_count": len(mounted),
            "m2_sources_count": len(m2_sources),
            "coding_repo_ok": bool(cres.ok and head1 != head0 and "a + b" in (repo / "calc.py").read_text(encoding="utf-8")),
        }
        assert metrics["c4_delivery_grade"] == "VERIFIED"
        assert metrics["manual_verify_grade"] == "VERIFIED"
        assert metrics["has_risk_control_memory"] and not metrics["question_polluted_memory"]
        assert metrics["proactive_parsed_deadline_or_checklist"] and metrics["share_processing_status"] == "saved"
        assert metrics["coding_repo_ok"]
        return metrics


def compare_against_ref(repo_root: Path, ref: str) -> int:
    """Run this exact benchmark against `ref` (in a disposable worktree) and current `src/`."""
    with tempfile.TemporaryDirectory(prefix="dae-equiv-wt-") as wt_parent:
        wt_dir = Path(wt_parent) / "baseline"
        subprocess.run(["git", "-C", str(repo_root), "worktree", "add", "--detach", str(wt_dir), ref], check=True, stdout=subprocess.DEVNULL)
        try:
            script = Path(__file__).resolve()
            base_env = {**os.environ, "PYTHONPATH": str(wt_dir / "src")}
            curr_env = {**os.environ, "PYTHONPATH": str(repo_root / "src")}
            base_raw = subprocess.check_output([sys.executable, str(script)], env=base_env, text=True).strip()
            curr_raw = subprocess.check_output([sys.executable, str(script)], env=curr_env, text=True).strip()
        finally:
            subprocess.run(["git", "-C", str(repo_root), "worktree", "remove", "--force", str(wt_dir)], check=False, stdout=subprocess.DEVNULL)

    base = json.loads(base_raw)
    curr = json.loads(curr_raw)
    print(f"BASELINE ({ref}): {json.dumps(base, ensure_ascii=False, sort_keys=True)}")
    print(f"CURRENT  (HEAD):  {json.dumps(curr, ensure_ascii=False, sort_keys=True)}")
    diffs = {k: (base.get(k), curr.get(k)) for k in sorted(set(base) | set(curr)) if base.get(k) != curr.get(k)}
    if diffs:
        print(f"DIFFS: {json.dumps(diffs, ensure_ascii=False, sort_keys=True)}", file=sys.stderr)
        return 1
    print(f"BENCHMARK_EXACT_EQUIVALENCE_OK ({len(curr)} verified deterministic metrics identical)")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare-ref", default="", help="Git ref to compare against current HEAD (e.g. c97cb9c)")
    args = parser.parse_args()
    if args.compare_ref:
        raise SystemExit(compare_against_ref(Path(__file__).resolve().parents[1], args.compare_ref))
    print(json.dumps(run_benchmark(), ensure_ascii=False, sort_keys=True))
