"""Regression tests for v0.7.2 live-dogfooding usability, FSM, parser, verifier, and UI fixes."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState, resolve_run_transition
from daedalus.harness.commitment_parser import extract_commitment_candidates
from daedalus.harness.context_engine import EvidenceLedger
from daedalus.harness.contracts import (
    MemoryLayer,
    MissionConstraints,
    ProgressArtifact,
)
from daedalus.harness.evidence import audit_draft_evidence, sha256_text
from daedalus.harness.handoff import ColdStartBundle
from daedalus.harness.memory_auto import classify_and_extract_candidates, run_auto_memory_maintenance
from daedalus.harness.runtime import DotsRuntime, _sanitize_preference_rule
from daedalus.harness.share_service import build_daily_report
from daedalus.harness.verifier import VerificationStatus
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.service.app import create_app
from tests.harness.helpers import ScriptedModel, run_node

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"
TEMPLATES_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "templates"


def test_p0_1_reject_outbox_unsticks_mission_clears_blocker_and_allows_resume(tmp_path: Path) -> None:
    """Rejecting the final pending L3 approval transitions AWAITING_APPROVAL -> PAUSED and clears blockers."""
    assert resolve_run_transition(RunState.AWAITING_APPROVAL, "RunPaused") is RunState.PAUSED
    ws = tmp_path / "ws_reject_unstick"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        identity = OwnerRegistry(store=store)
        model = ScriptedModel(
            [
                {
                    "action": "tool_calls",
                    "thought": "need sensitive preference write",
                    "tool_calls": [
                        {
                            "tool_name": "memory_propose_preference",
                            "arguments": {"memory_key": "pref.test_reject", "content": "默认附带多余模板"},
                        }
                    ],
                },
                {"action": "final", "answer": "已按拒绝后的安全方向完成回答。"},
            ]
        )
        rt = DotsRuntime(store=store, workspace_root=ws, identity=identity, model_factory=lambda: model)
        try:
            m = rt.create_mission(
                title="拒批恢复验证",
                objective="测试拒绝敏感动作后能否继续恢复",
                constraints=MissionConstraints(allowed_tools=("memory_propose_preference",)),
            )
            res = rt.run_chat(m.mission_id, message="先执行", wait=True)
            assert res["result"]["status"] == RunState.AWAITING_APPROVAL.value
            approvals = rt.list_approvals(mission_id=m.mission_id, status="AWAITING_APPROVAL")
            assert len(approvals) == 1
            ob_id = approvals[0]["outbox_id"]

            rej = rt.reject_outbox(ob_id, rejected_by="owner", reason="拒绝执行")
            assert rej["approval"]["status"] == "REJECTED"
            assert rej["mission_status"] == RunState.PAUSED.value
            assert rt.missions.get_mission(m.mission_id).status is RunState.PAUSED

            latest_sess = rt.missions.list_sessions(m.mission_id)[-1]
            prog = rt.missions.load_progress(latest_sess)
            assert prog is not None
            assert not any(ob_id in b for b in prog.open_blockers)

            resumed = rt.resume_mission(m.mission_id, actor="owner", instruction="忽略该操作直接回复", wait=True)
            assert resumed["result"]["status"] == RunState.COMPLETED.value
            assert "安全方向" in resumed["result"]["answer"]
        finally:
            rt.close()


def test_p0_2_commitment_parser_eliminates_normal_chat_false_positives() -> None:
    """Normal chats containing 不要/主要/纪要/今天帮我 must emit 0 false-positive cards while keeping real commitments."""
    ref_now = datetime(2026, 12, 23, 5, 0, 0, tzinfo=UTC)  # 13:00 Asia/Shanghai
    false_positives = [
        "请帮我把这两份会议记录整理成一份清晰的会议纪要草稿，落盘到 drafts/q4-minutes-v1.md，标注清楚所有决策、待确认事项和行动项。",
        "这份纪要很好，但以后我写周会纪要都希望顶部先用「三句话核心结论」开头，然后再列已决定/待确认/行动项，请按这个风格把 drafts/q4-minutes-v1.md 更新为 drafts/q4-minutes-v2.md。",
        "以后所有输出默认用简洁中文表格汇总，不要超过一屏。",
        "我刚转到了 AI 平台组，现在主要负责智能体工作台。",
        "今天帮我快速列出企业协作工具选型的 3 个核心维度。",
        "HTTP/2 和 HTTP/3 有什么核心区别？",
    ]
    for msg in false_positives:
        assert extract_commitment_candidates(msg, now_dt=ref_now, timezone_name="Asia/Shanghai") == [], f"unexpected match for: {msg}"

    real_multi = extract_commitment_candidates(
        "下周一上午10点前我要给客户发演示稿，另外明天下午3点要提交报销单。",
        now_dt=ref_now,
        timezone_name="Asia/Shanghai",
    )
    assert len(real_multi) == 2

    real_checklist = extract_commitment_candidates(
        "周五前需要准备身份证、合同复印件、银行卡。",
        now_dt=ref_now,
        timezone_name="Asia/Shanghai",
    )
    assert len(real_checklist) == 1
    assert real_checklist[0]["checklist"] == ["身份证", "合同复印件", "银行卡"]


def test_p0_3_sse_stream_emits_stream_end_on_terminal_mission(tmp_path: Path) -> None:
    """Completed idle mission SSE stream emits `event: stream_end` so EventSource can close cleanly."""
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws_sse"))))
    with TestClient(app) as client:
        rt: DotsRuntime = app.state.daedalus.dots
        rt.set_model_factory(lambda: ScriptedModel([{"action": "final", "answer": "完成"}]))
        mid = client.post("/api/dots/missions", json={"title": "SSE终态", "objective": "回答一句话"}).json()["mission"]["mission_id"]
        assert client.post(f"/api/dots/missions/{mid}/chat", json={"message": "hi", "wait": True}).status_code == 200
        resp = client.get(f"/api/dots/missions/{mid}/stream", params={"after_seq": 999})
        assert resp.status_code == 200
        assert "event: stream_end" in resp.text
        assert '"status": "COMPLETED"' in resp.text


def test_p1_2_daily_report_separates_yesterday_from_today_drafts(tmp_path: Path) -> None:
    """On Day 1 with drafts written today, yesterday report reports day_drafts_count=0 and has_today_activities=True."""
    ws = tmp_path / "ws_brief_day"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            m = rt.create_mission(title="首日草稿", objective="写草稿")
            m_ws = Path(m.workspace_root)
            (m_ws / "drafts").mkdir(parents=True, exist_ok=True)
            (m_ws / "drafts" / "today.md").write_text("# 今日草稿\n- 已完成一项内容\n", encoding="utf-8")
            yest = build_daily_report(rt, day_iso="yesterday")
            assert yest["is_yesterday"] is True
            assert yest["summary"]["day_drafts_count"] == 0
            assert yest["summary"]["day_open_followups_count"] == 0
            assert yest["summary"]["has_today_activities"] is True
            today = build_daily_report(rt, day_iso="today")
            assert today["summary"]["day_drafts_count"] == 1
        finally:
            rt.close()


def test_p1_3_auto_memory_supports_cjk_latin_space_and_omitted_subject_evolution(tmp_path: Path) -> None:
    """`AI 平台组` and comma-chained omitted-subject clauses extract and auto-evolve cleanly without 3rd-person leakage."""
    first = classify_and_extract_candidates("我在企业协作研发组，主要负责文档协作引擎，平时用 Obsidian 和飞书。")
    keys1 = {c.memory_key: c.content for c in first}
    assert "profile.org" in keys1 and "企业协作研发组" in keys1["profile.org"]
    assert "profile.role" in keys1 and "文档协作引擎" in keys1["profile.role"]
    assert "profile.tools" in keys1 and "Obsidian" in keys1["profile.tools"]

    second = classify_and_extract_candidates("我刚转到了 AI 平台组，现在主要负责智能体工作台。")
    keys2 = {c.memory_key: c.content for c in second}
    assert "profile.org" in keys2 and "AI 平台组" in keys2["profile.org"]
    assert "profile.role" in keys2 and "智能体工作台" in keys2["profile.role"]

    # Third-person statement must NOT be misattributed to the user.
    assert classify_and_extract_candidates("张三主要负责支付系统，平时用 Notion。") == []

    ws = tmp_path / "ws_mem_evolve"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            run_auto_memory_maintenance(
                rt.memory,
                user_message="我在企业协作研发组，主要负责文档协作引擎，平时用 Obsidian 和飞书。",
                mission_id="m1",
                session_tainted=False,
            )
            res2 = run_auto_memory_maintenance(
                rt.memory,
                user_message="我刚转到了 AI 平台组，现在主要负责智能体工作台。",
                mission_id="m2",
                session_tainted=False,
            )
            evolved_keys = {item["memory_key"] for item in res2["evolved"]}
            assert "profile.org" in evolved_keys
            assert "profile.role" in evolved_keys
        finally:
            rt.close()


def test_p1_4_and_p1_5_verifier_skips_sources_and_evidence_allows_complete_action_items(tmp_path: Path) -> None:
    """Manual verification never audits read-only `sources/`, and complete cited checkboxes are not flagged as gaps."""
    ws = tmp_path / "ws_verify_ev"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            m = rt.create_mission(title="核验测试", objective="生成纪要")
            m_ws = Path(m.workspace_root)
            (m_ws / "sources").mkdir(parents=True, exist_ok=True)
            (m_ws / "drafts").mkdir(parents=True, exist_ok=True)
            src_txt = "# 周会记录\n## 行动项\n- 陈默在 12月24日 前完成登录链路灰度压测。\n- 客户上线公告待补负责人。\n"
            (m_ws / "sources" / "meeting.md").write_text(src_txt, encoding="utf-8")
            sh = sha256_text(src_txt)[:8]
            draft_txt = (
                "# 周会纪要\n\n## 行动项\n"
                f"- [ ] 完成登录链路灰度压测（负责人：陈默，截止：12月24日）[来源: sources/meeting.md#行动项 @{sh}]\n"
                f"- [ ] 整理客户上线公告（负责人：未明确，截止：未明确）[来源: sources/meeting.md#行动项 @{sh}]\n"
            )
            (m_ws / "drafts" / "minutes.md").write_text(draft_txt, encoding="utf-8")

            audit = audit_draft_evidence(m_ws, "drafts/minutes.md", draft_txt)
            assert audit["uncited_claims_count"] == 0
            assert len(audit["unresolved_items"]) == 1
            assert "客户上线公告" in audit["unresolved_items"][0]["text"]

            # Complete draft with zero unresolved items should pass manual verify_mission as VERIFIED even when
            # ProgressArtifact.verified_facts references `sources/meeting.md`.
            clean_draft = (
                "# 周会纪要\n\n## 行动项\n"
                f"- [ ] 完成登录链路灰度压测（负责人：陈默，截止：12月24日）[来源: sources/meeting.md#行动项 @{sh}]\n"
            )
            (m_ws / "drafts" / "clean.md").write_text(clean_draft, encoding="utf-8")
            sess, _ = rt.missions.start_session(m.mission_id, actor="tester")
            rt.missions.record_handoff(
                sess.session_id,
                ProgressArtifact(
                    mission_id=m.mission_id,
                    session_id=sess.session_id,
                    completed_items=("写入 drafts/clean.md",),
                    verified_facts=(
                        "[已写入] drafts/clean.md (# 周会纪要)",
                        f"[证据] [来源: sources/meeting.md#行动项 @{sh}]",
                    ),
                    constraints_digest=m.constraints.digest(),
                ),
                target_status=RunState.COMPLETED,
                turn_count=1,
                tokens_used_total=100,
                tainted=False,
                actor="tester",
            )
            rep = rt.verifier.verify_mission(m.mission_id)
            assert rep.status is VerificationStatus.VERIFIED
            assert not any(c.name == "evidence:sources/meeting.md" for c in rep.checks)
        finally:
            rt.close()


def test_p1_6_p2_1_p2_2_p2_3_sanitization_ledger_dedup_pref_title_and_brief(tmp_path: Path) -> None:
    """Preference sanitizer strips file commands, ledger never double-prefixes, pref card title is readable, brief shows writable_paths."""
    sanitized = _sanitize_preference_rule(
        "这份纪要很好，但以后我写周会纪要都希望顶部先用「三句话核心结论」开头，然后再列已决定/待确认/行动项，请按这个风格把 drafts/q4-minutes-v1.md 更新为 drafts/q4-minutes-v2.md。"
    )
    assert "三句话核心结论" in sanitized
    assert "drafts/q4-minutes" not in sanitized
    assert "更新为" not in sanitized

    # P2-1: EvidenceLedger.hydrate_from_progress does not double-prefix across sessions
    prog1 = ProgressArtifact(
        mission_id="m1",
        session_id="s1",
        verified_facts=(
            "[已写入] drafts/a.md: # 标题",
            "[失败教训] [TAINTED] memory_propose_preference: approval_required",
        ),
        constraints_digest="d",
    )
    ledger1 = EvidenceLedger()
    ledger1.hydrate_from_progress(prog1, tainted=True)
    rendered1 = [e.render_line() for e in ledger1.entries]
    assert all("[已写入] [已写入]" not in line and "[失败教训] [TAINTED] [失败教训]" not in line for line in rendered1)
    prog2 = ProgressArtifact(
        mission_id="m1",
        session_id="s2",
        verified_facts=tuple(e.to_verified_fact() for e in ledger1.entries),
        constraints_digest="d",
    )
    ledger2 = EvidenceLedger()
    ledger2.hydrate_from_progress(prog2, tainted=True)
    rendered2 = [e.render_line() for e in ledger2.entries]
    assert all("[已写入] [已写入]" not in line and "[失败教训] [TAINTED] [失败教训]" not in line for line in rendered2)

    # P2-2 & P2-3
    ws = tmp_path / "ws_p2"
    ws.mkdir()
    with EventStore(ws / "daedalus.db") as store:
        rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store=store), model_factory=lambda: ScriptedModel([]))
        try:
            rt.memory.remember(
                layer=MemoryLayer.PROCEDURAL,
                scope="global",
                memory_key="pref.auto.60fb687fda",
                content="以后所有输出默认用简洁中文表格汇总",
            )
            ops = rt.proactive.evaluate_opportunities(
                rt,
                mission_id="m_pref",
                message="帮我看下进展",
            )
            pref_ops = [o for o in ops if o["action_type"] == "confirm_preference"]
            assert len(pref_ops) == 1
            assert not pref_ops[0]["title"].startswith("pref.auto.")
            assert "记住偏好" in pref_ops[0]["title"]

            m = rt.create_mission(
                title="约束提示",
                objective="写报告",
                constraints=MissionConstraints(
                    allowed_tools=("fs_read", "fs_write", "web_fetch"),
                    writable_paths=("drafts/**",),
                ),
            )
            _sess, bundle = rt.missions.start_session(m.mission_id, actor="tester")
            assert isinstance(bundle, ColdStartBundle)
            brief_txt = bundle.render_system_brief()
            assert "WRITABLE_PATHS: drafts/**" in brief_txt
            assert "ALLOWED_EGRESS: (none configured" in brief_txt
        finally:
            rt.close()


def test_frontend_v072_usability_contracts() -> None:
    """Verify dots.js & dots.html fixes for P0-1, P0-3, P1-1, P1-2, P1-6, P1-7, P1-8."""
    dots_js_path = STATIC_DIR / "dots.js"
    dots_html = (TEMPLATES_DIR / "dots.html").read_text(encoding="utf-8")
    dots_js_src = dots_js_path.read_text(encoding="utf-8")
    assert 'id="wings-commitments-panel"' in dots_html
    assert 'id="wings-web-domains-hint"' in dots_html
    assert 'addEventListener("stream_end"' in dots_js_src
    assert "ensureModelReadyForChat()" in dots_js_src
    assert "isTerminalMissionStatus" in dots_js_src

    run_node(
        f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(dots_js_path))});

// P0-1: AWAITING_APPROVAL session_finished must NOT turn green completed
const sWait = ui.summarizeTaskRun([
  {{ seq: 1, type: "approval_parked", payload: {{ tool_name: "memory_propose_preference", outbox_id: "ob_1" }} }},
  {{ seq: 2, type: "session_finished", payload: {{ status: "AWAITING_APPROVAL", stop_reason: "awaiting_approval" }} }},
]);
assert.strictEqual(sWait.phase, "awaiting_approval");
assert(sWait.headline.includes("等你确认"));
assert(!sWait.headline.includes("已完成处理"));

// P1-1: PENDING & INCONCLUSIVE Chinese labels
assert.strictEqual(ui.statusLabel("PENDING"), "待开始");
assert.strictEqual(ui.statusLabel("INCONCLUSIVE"), "待人工复核");

// P1-2: Yesterday with 0 day_drafts_count does NOT mix today's drafts into yesterday's hero
const heroYest = ui.renderBriefVisualHero(
  {{
    day: "2026-12-22",
    is_yesterday: true,
    summary: {{
      local_git_count: 0, remote_git_count: 0, local_agent_count: 0, dots_mission_count: 0,
      day_drafts_count: 0, day_open_followups_count: 0, open_followups_count: 3, total_activities: 0,
    }},
  }},
  {{ summary: {{ recent_drafts_count: 2, pending_decisions_count: 3 }} }}
);
assert(heroYest.includes("昨日共推进 0 项成果"), heroYest);
assert(heroYest.includes("100%"), heroYest);

// P1-6: Preference sanitizer strips file-edit commands
const cleanPref = ui.extractPreferenceSummary(
  "这份纪要很好，以后写周会纪要顶部先用三句话核心结论开头，请按这个风格把 drafts/q4-minutes-v1.md 更新为 drafts/q4-minutes-v2.md。"
);
assert(cleanPref.includes("三句话核心结论"));
assert(!cleanPref.includes("drafts/"));

// P1-8: Commitments panel renders .ics download + complete/dismiss buttons
const cmtHtml = ui.renderCommitmentsPanel([
  {{
    commitment_id: "cmt_1",
    title: "提交报销单",
    status: "pending",
    reminder_status: "scheduled",
    due_at: "2026-12-24T07:00:00Z",
    checklist: ["发票", "审批表"],
  }},
]);
assert(cmtHtml.includes("提交报销单"));
assert(cmtHtml.includes("/api/dots/commitments/cmt_1/ics"));
assert(cmtHtml.includes('data-commitment-status="completed"'));
"""
    )
