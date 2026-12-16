# ruff: noqa: RUF001
"""Wave 2.4.2 Consistency Convergence & State-Integrity Acceptance Suite.

Validates every P0 & P1 finding from the Wave 2.4.1 audit:
- P0.1: Real subprocess `os._exit(1)` share crash recovery (`RUNNING -> PAUSED` with
  `recovered=True`) resumes automatically via `_drain_share_inbox_queue`, while human
  `PAUSED` continues blocking both `_drain_share_inbox_queue` and `start_session(actor="mobile")`.
- P0.2: Manual user resume transitions read `paused` shares to `processed` + radar `completed`
  (while leaving unread `paused` shares `paused`).
- P0.3: Local commitment actions (`create_reminder`/`create_checklist`) run in ONE atomic SQLite
  transaction (zero `__IN_PROGRESS__` orphans); cross-store `__IN_PROGRESS__` left by a crashed
  subprocess (`os._exit(1)`) is cleaned up on startup and reclaimed cleanly by the new lock owner.
- P0.4: Duplicate-filename shares (`报价单.md`) with different contents stay isolated on disk with
  immutable `blob_sha256` & `original_filename`; content drift is caught during both verification
  and cross-mission mounting (restoring the immutable original version from `blob_store`).
- P1.1–P1.5: `action_key -> target_id -> commitment_id` hydration across `due_at` edits; CSS
  `[hidden]` override protection; async `recall_shares` draft/mission-switch protection in real
  `dots.js`; cross-mission recommendation/cooldown isolation; stale-version reminder suppression.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.identity import OwnerRegistry
from daedalus.config import Settings, WorkspaceSettings
from daedalus.domain.fsm import RunState
from daedalus.harness.channels import ChannelDispatcher, MemoryChannel
from daedalus.harness.handoff import MissionAutoResumeBlockedError
from daedalus.harness.proactive_actions import ProactiveActionError
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message
from daedalus.service.app import create_app


class _ScriptedModel:
    def __init__(self, responses: list[dict[str, Any]], *, gate: threading.Event | None = None) -> None:
        self._responses = list(responses)
        self._gate = gate
        self.calls = 0
        self.model = "fake-wave242"

    def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
        self.calls += 1
        if self._gate is not None and self.calls == 1:
            self._gate.wait(timeout=5.0)
        payload = (
            self._responses.pop(0)
            if self._responses
            else {"action": "final", "thought": "done", "answer": "整理完成"}
        )
        return Completion(
            text=json.dumps(payload, ensure_ascii=False),
            model=self.model,
            prompt_tokens=16,
            completion_tokens=16,
        )


def test_p0_1_real_subprocess_crash_share_recovery_vs_human_pause_and_race_guard(
    tmp_path: Path,
) -> None:
    """Real `os._exit(1)` crash recovers PAUSED & completes share; human pause stays blocked."""
    ws = tmp_path / "ws_subproc_crash"
    ws.mkdir()

    # Step 1: Child process starts a share session (mission=RUNNING, share=processing) then hard-exits!
    child_code = f"""
import os
from pathlib import Path
from daedalus.application.identity import OwnerRegistry
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore

ws = Path({json.dumps(str(ws))})
store = EventStore(ws / "events.db")
rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store), model_factory=lambda: None)
sh = rt.handle_mobile_share(
    title="崩溃恢复攻略",
    text="关键代号 CRASH-OK-888。",
    filename="crash_note.md",
    auto_chat=False,
)
mid = sh["mission_id"]
sid = sh["share_id"]
rt.missions.start_session(mid, actor="mobile", allow_resume_from_user_pause=False)
with store.transaction() as conn:
    conn.execute("UPDATE share_items SET processing_status = 'processing' WHERE share_id = ?", (sid,))
Path(ws / "crash_ids.txt").write_text(f"{{mid}}\\n{{sid}}", encoding="utf-8")
os._exit(1)
"""
    proc = subprocess.run([sys.executable, "-c", child_code], capture_output=True, text=True)
    assert proc.returncode == 1
    mid, sid = (ws / "crash_ids.txt").read_text(encoding="utf-8").splitlines()

    # Step 2: Parent starts fresh DotsRuntime -> startup_reconcile turns RUNNING -> PAUSED (recovered=True)
    # and MUST auto-resume queued share cleanly without treating crash-PAUSED as human-PAUSED!
    with EventStore(ws / "events.db") as store2:
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            model_factory=lambda: _ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "read crash recovered share",
                        "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/crash_note.md"}}],
                    },
                    {"action": "final", "thought": "done", "answer": "崩溃恢复后已读取并整理完成。"},
                ]
            ),
        )
        try:
            deadline = time.time() + 5.0
            while time.time() < deadline:
                cur = rt2.shares.get_shares_by_ids([sid])[0]
                if cur.processing_status == "processed":
                    break
                time.sleep(0.05)

            final_sh = rt2.shares.get_shares_by_ids([sid])[0]
            assert final_sh.processing_status == "processed"
            rad = rt2.radar.get_item(f"ingest:{sid}")
            assert rad is not None and rad["status"] == "completed"

            # Step 3: Human-paused mission MUST still block both `_drain_share_inbox_queue` AND direct `start_session`!
            m_human = rt2.create_mission(title="人工暂停测试", objective="pause guard")
            rt2.pause_mission(m_human.mission_id, actor="owner", reason="user_hold")
            sh_hold = rt2.handle_mobile_share(
                title="暂停期间入队",
                text="等待恢复。",
                mission_id=m_human.mission_id,
                auto_chat=True,
            )
            assert sh_hold["dispatched"] is False
            assert rt2.shares.get_shares_by_ids([sh_hold["share_id"]])[0].processing_status == "queued"

            with pytest.raises(MissionAutoResumeBlockedError):
                rt2.missions.start_session(
                    m_human.mission_id,
                    actor="mobile",
                    allow_resume_from_user_pause=False,
                )
        finally:
            rt2.close()


def test_p0_2_manual_resume_exits_paused_and_keeps_unread_paused(tmp_path: Path) -> None:
    """User resuming a paused share mission settles read shares to `processed` without losing unread ones."""
    ws = tmp_path / "ws_manual_resume"
    ws.mkdir()
    gate = threading.Event()
    started = threading.Event()

    class _PauseGateModel:
        def __init__(self) -> None:
            self.calls = 0
            self.model = "fake-manual-resume"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            self.calls += 1
            started.set()
            gate.wait(timeout=4.0)
            return Completion(
                text=json.dumps({"action": "final", "thought": "stop", "answer": "已暂停"}),
                model=self.model,
                prompt_tokens=10,
                completion_tokens=10,
            )

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _PauseGateModel(),
        )
        try:
            sh = rt.handle_mobile_share(
                title="暂停待恢复笔记",
                text="待人工指令继续读取。",
                filename="paused_note.md",
                auto_chat=True,
            )
            sid = sh["share_id"]
            mid = sh["mission_id"]
            assert started.wait(timeout=3.0)
            rt.pause_mission(mid, actor="owner", reason="user_paused_share")
            gate.set()

            deadline = time.time() + 4.0
            while time.time() < deadline:
                if rt.shares.get_shares_by_ids([sid])[0].processing_status == "paused" and not rt.is_mission_busy(mid):
                    break
                time.sleep(0.05)
            assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "paused"

            # Unrelated human followup without reading `paused_note.md` leaves share `paused`
            rt.set_model_factory(
                lambda: _ScriptedModel([{"action": "final", "thought": "ok", "answer": "先聊点别的。"}])
            )
            rt.run_chat(mid, message="先说个别的", actor="owner", wait=True)
            assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "paused"

            # Human resume that actually reads `sources/paused_note.md` exits `paused` -> `processed`!
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "read paused share",
                            "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/paused_note.md"}}],
                        },
                        {"action": "final", "thought": "done", "answer": "已根据你的指示继续并读完该笔记。"},
                    ]
                )
            )
            res = rt.run_chat(mid, message="继续把刚才暂停的分享读完整理", actor="owner", wait=True)
            assert res["result"]["status"] == RunState.COMPLETED.value
            done_s = rt.shares.get_shares_by_ids([sid])[0]
            assert done_s.processing_status == "processed"
            rad = rt.radar.get_item(f"ingest:{sid}")
            assert rad is not None and rad["status"] == "completed"
        finally:
            rt.close()


def test_p0_3_atomic_local_idempotency_and_crash_in_progress_recovery(tmp_path: Path) -> None:
    """Local actions leave zero `__IN_PROGRESS__` rows; foreign crash slots recover cleanly on restart."""
    ws = tmp_path / "ws_idemp_crash"
    ws.mkdir()

    # Subprocess leaves a foreign `__IN_PROGRESS__` row in `action_executions` then crashes via `os._exit(1)`
    child_code = f"""
import os
from pathlib import Path
from daedalus.application.identity import OwnerRegistry
from daedalus.domain.ids import utc_now
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.store.event_store import EventStore

ws = Path({json.dumps(str(ws))})
store = EventStore(ws / "events.db")
rt = DotsRuntime(store=store, workspace_root=ws, identity=OwnerRegistry(store), model_factory=lambda: None)
m = rt.create_mission(title="CrashRecall", objective="recall")
sh = rt.handle_mobile_share(
    title="崩溃预占收藏",
    text="跨进程恢复验证正文。",
    filename="crash_recall.md",
    mission_id=m.mission_id,
    auto_chat=False,
)
with store.transaction() as conn:
    conn.execute(
        '''
        INSERT INTO action_executions (action_key, action_type, payload_digest, result_json, owner_instance_id, created_at)
        VALUES ('crashed-recall-key', 'recall_shares', 'old_digest', '__IN_PROGRESS__', 'dead_inst_999', ?)
        ''',
        (utc_now(),),
    )
Path(ws / "recall_ids.txt").write_text(f"{{m.mission_id}}\\n{{sh['share_id']}}", encoding="utf-8")
os._exit(1)
"""
    proc = subprocess.run([sys.executable, "-c", child_code], capture_output=True, text=True)
    assert proc.returncode == 1
    mid, sid = (ws / "recall_ids.txt").read_text(encoding="utf-8").splitlines()

    with EventStore(ws / "events.db") as store2:
        rt2 = DotsRuntime(
            store=store2,
            workspace_root=ws,
            identity=OwnerRegistry(store2),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            # Startup reconciled the orphaned slot -> calling accept_action with the same key succeeds IMMEDIATELY!
            t0 = time.monotonic()
            res = rt2.accept_proactive_action(
                action_type="recall_shares",
                action_key="crashed-recall-key",
                payload={"share_ids": [sid], "mission_id": mid},
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5
            assert res["accepted"] is True and res["shares"][0]["used_count"] == 1

            # Failed local action rolls back atomically with ZERO orphan commitment/feedback/execution rows
            with pytest.raises(ProactiveActionError):
                rt2.accept_proactive_action(
                    action_type="create_reminder",
                    action_key="atomic-fail-key",
                    payload={"title": "失败事务回滚", "due_at": "invalid-date", "reminder_at": "bad"},
                )
            assert rt2.proactive.list_commitments() == []
            assert not any(
                f["action_key"] == "atomic-fail-key"
                for f in rt2.proactive.list_action_feedback()
            )
            assert (
                store2.connection.execute(
                    "SELECT COUNT(*) FROM action_executions WHERE action_key = 'atomic-fail-key'"
                ).fetchone()[0]
                == 0
            )

            # High-concurrency local action writes commitment + target_id in one SQLite transaction
            barrier = threading.Barrier(4)
            rem_iso = (datetime.now(UTC) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            due_iso = (datetime.now(UTC) + timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")

            def _hit() -> dict[str, Any]:
                barrier.wait(timeout=3.0)
                return rt2.accept_proactive_action(
                    action_type="create_reminder",
                    action_key="atomic-local-concurrent",
                    payload={"title": "单事务原子提醒", "due_at": due_iso, "reminder_at": rem_iso, "mission_id": mid},
                )

            with ThreadPoolExecutor(max_workers=4) as pool:
                outs = [f.result(timeout=5.0) for f in [pool.submit(_hit) for _ in range(4)]]
            cids = {o["commitment"]["commitment_id"] for o in outs}
            assert len(cids) == 1
            fb = next(
                f for f in rt2.proactive.list_action_feedback() if f["action_key"] == "atomic-local-concurrent"
            )
            assert fb["target_id"] == next(iter(cids))
        finally:
            rt2.close()


def test_p0_4_duplicate_filename_immutable_content_version_isolation_and_mount(
    tmp_path: Path,
) -> None:
    """Two shares with same filename keep separate content versions; tampered disk cannot fool read or mount."""
    ws = tmp_path / "ws_version_iso"
    ws.mkdir()
    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            inbox = rt.create_mission(title="📱 手机分享收件箱", objective="inbox")
            other = rt.create_mission(title="比价复核", objective="mount immutable")

            s_a = rt.handle_mobile_share(
                title="报价单",
                text="供应商甲：总价 8,000 元。",
                filename="报价单.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            s_b = rt.handle_mobile_share(
                title="报价单",
                text="供应商乙：总价 12,000 元。",
                filename="报价单.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            id_a, id_b = s_a["share_id"], s_b["share_id"]
            assert id_a != id_b
            path_a = s_a["saved_file"]["path"]
            path_b = s_b["saved_file"]["path"]
            assert path_a != path_b
            assert s_a["share"]["original_filename"] == "报价单.md"
            assert s_b["share"]["original_filename"] == "报价单.md"
            assert s_a["share"]["blob_sha256"] != s_b["share"]["blob_sha256"]

            # Reading ONLY B marks B `processed` and leaves A `needs_review`
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "read B only",
                            "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": path_b}}],
                        },
                        {"action": "final", "thought": "ok", "answer": "只核对了乙报价 12,000 元。"},
                    ]
                )
            )
            rt.run_chat(inbox.mission_id, message="核对乙报价", wait=True, share_batch_ids=(id_a, id_b))
            assert rt.shares.get_shares_by_ids([id_b])[0].processing_status == "processed"
            assert rt.shares.get_shares_by_ids([id_a])[0].processing_status == "needs_review"

            # Now overwrite A's disk file externally with 12,000 元 bytes -> stale read MUST NOT pass A!
            disk_a = ws / "dots_missions" / inbox.mission_id / path_a
            disk_b = ws / "dots_missions" / inbox.mission_id / path_b
            disk_a.write_bytes(disk_b.read_bytes())

            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "read tampered path A",
                            "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": path_a}}],
                        },
                        {"action": "final", "thought": "ok", "answer": "读了报价单路径。"},
                    ]
                )
            )
            rt.run_chat(inbox.mission_id, message="核对甲报价", wait=True, share_batch_ids=(id_a,))
            assert rt.shares.get_shares_by_ids([id_a])[0].processing_status == "needs_review"

            # Yet recalling A into `other` mission mounts A's immutable 8,000 元 content from blob_store!
            recalled = rt.accept_proactive_action(
                action_type="recall_shares",
                action_key="recall-immutable-a",
                payload={"share_ids": [id_a], "mission_id": other.mission_id},
            )
            mounted_rel = recalled["shares"][0]["mounted_rel_path"]
            mounted_text = (ws / "dots_missions" / other.mission_id / mounted_rel).read_text(encoding="utf-8")
            assert "8,000" in mounted_text and "12,000" not in mounted_text
        finally:
            rt.close()


def test_p1_target_id_hydration_css_hidden_draft_guard_cross_mission_and_stale_reminder_events(
    tmp_path: Path,
) -> None:
    """Covers all five Wave 2.4.2 P1 fixes end to end (HTTP + SQLite + Node VM dots.js)."""
    repo_root = Path(__file__).resolve().parents[2]
    dots_js = repo_root / "src" / "daedalus" / "service" / "static" / "dots.js"
    dots_css = repo_root / "src" / "daedalus" / "service" / "static" / "dots.css"

    # P1.2: Explicit CSS [hidden] rule overrides display:flex
    css_text = dots_css.read_text(encoding="utf-8")
    assert ".wings-proactive-actions[hidden]" in css_text
    assert ".wings-proactive-result[hidden]" in css_text
    assert "display: none !important" in css_text

    # P1.4 & P1.1 backend HTTP check
    ws = tmp_path / "ws_p1_all"
    channels = ChannelDispatcher([MemoryChannel()])
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws))))
    with TestClient(app) as client:
        rt: DotsRuntime = app.state.daedalus.dots
        rt.channels = channels
        ma = rt.create_mission(title="项目A", objective="A")
        mb = rt.create_mission(title="项目B", objective="B")

        # P1.4: Dismissing in A does NOT suppress recommendation in B!
        ref_now = datetime(2026, 12, 16, 7, 0, 0, tzinfo=UTC)
        ops_a = rt.proactive.evaluate_opportunities(
            rt,
            mission_id=ma.mission_id,
            message="周五下午四点前提交报名表，需要一寸照片。",
            now_dt=ref_now,
        )
        assert ops_a
        for op in ops_a:
            rt.proactive.record_dismiss(op["action_key"], op["action_type"], now_dt=ref_now)
        assert (
            rt.proactive.evaluate_opportunities(
                rt,
                mission_id=ma.mission_id,
                message="周五下午四点前提交报名表，需要一寸照片。",
                now_dt=ref_now,
            )
            == []
        )
        ops_b = rt.proactive.evaluate_opportunities(
            rt,
            mission_id=mb.mission_id,
            message="周五下午四点前提交报名表，需要一寸照片。",
            now_dt=ref_now,
        )
        assert len(ops_b) == 2 and ops_b[0]["action_key"] != ops_a[0]["action_key"]

        # P1.1: User modifies `due_at` from Friday -> Monday when accepting -> target_id stays bound!
        edited_monday = "2026-12-21T08:00:00Z"
        edited_payload = dict(ops_b[0]["payload"])
        edited_payload["due_at"] = edited_monday
        edited_payload["reminder_at"] = "2026-12-20T08:00:00Z"
        acc = client.post(
            "/api/dots/proactive/actions/accept",
            json={
                "action_type": ops_b[0]["action_type"],
                "action_key": ops_b[0]["action_key"],
                "payload": edited_payload,
                "actor": "owner",
            },
        )
        assert acc.status_code == 200
        cmt_id = acc.json()["commitment"]["commitment_id"]

        list_body = client.get("/api/dots/commitments").json()
        fb_by_key = {fb["action_key"]: fb for fb in list_body["action_feedback"]}
        assert fb_by_key[ops_b[0]["action_key"]]["target_id"] == cmt_id

        # P1.1 Node verification: original Friday event + edited Monday commitment + target_id -> MUST render settled!
        node_p11 = f"""
const assert = require("assert");
const ui = require({json.dumps(str(dots_js))});
const originalEvt = {{
  seq: 99,
  type: "proactive_opportunities",
  payload: {{ opportunities: {json.dumps(ops_b, ensure_ascii=False)} }},
}};
const html = ui.renderTimelineEvent(originalEvt, {{
  commitments: {json.dumps(list_body["commitments"], ensure_ascii=False)},
  feedbackByKey: {json.dumps(fb_by_key, ensure_ascii=False)},
  enabledChannels: {json.dumps(list_body["enabled_channels"], ensure_ascii=False)},
}});
assert.ok(html.includes({json.dumps(cmt_id)}), "edited-due_at card must hydrate via target_id -> commitment_id");
assert.ok(html.includes("已安排"), "edited-due_at card must render settled badge, not pending");
assert.ok(html.includes('class="wings-proactive-actions" hidden'), "settled card actions must carry hidden attr");
"""
        proc_p11 = subprocess.run(["node", "-e", node_p11], capture_output=True, text=True)
        assert proc_p11.returncode == 0, f"P1.1 Node check failed:\n{proc_p11.stderr}"

        # P1.5: Stale reminder outcome must NOT emit `commitment_reminder_delivered`!
        rt.triggers.stop()
        past_due = "2026-12-16T09:59:00Z"
        past_rem = "2026-12-16T09:58:00Z"
        c_stale = rt.create_commitment(
            title="版本事件抑制测试",
            due_at=past_due,
            reminder_at=past_rem,
            mission_id=mb.mission_id,
        )
        cid_s = c_stale["commitment_id"]
        claimed = rt.proactive.claim_due_reminders(now_dt=datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC))
        stale_cmt = next(c for c in claimed if c.commitment_id == cid_s)
        old_ver = stale_cmt.reminder_version
        # User edits reminder_at while worker held `stale_cmt` -> reminder_version bumps!
        rt.update_commitment(cid_s, reminder_at="2026-12-22T09:00:00Z")

        # Monkeypatch claim_due_reminders once to simulate an in-flight worker racing in `_tick_due_commitments`
        orig_claim = rt.proactive.claim_due_reminders
        rt.proactive.claim_due_reminders = lambda _now=None: [stale_cmt]  # type: ignore[method-assign]
        try:
            decisions = rt._tick_due_commitments(datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC))
        finally:
            rt.proactive.claim_due_reminders = orig_claim  # type: ignore[method-assign]

        assert len(decisions) == 1
        assert decisions[0].fired is False and decisions[0].reason == "commitment_reminder_stale_version"
        evts_mb = rt.events.events_after(mb.mission_id, after_seq=0)
        assert not any(
            e.event_type == "commitment_reminder_delivered"
            and e.payload.get("commitment_id") == cid_s
            for e in evts_mb
        )
        live_s = rt.proactive.get_commitment(cid_s)
        assert live_s is not None and live_s.reminder_status == "scheduled" and live_s.reminder_version > old_ver

    # P1.3: Async `recall_shares` in real Node VM `dots.js` MUST NOT overwrite draft when user switches/types mid-flight!
    node_p13 = f"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync({json.dumps(str(dots_js))}, "utf8");
let domReady = null;
let resolveAcceptFetch = null;

function makeEl(id, extra) {{
  const listeners = {{}};
  return Object.assign({{
    id: id || "",
    dataset: {{}},
    style: {{}},
    classList: {{
      _set: new Set(),
      add: function (c) {{ this._set.add(c); }},
      remove: function (c) {{ this._set.delete(c); }},
      toggle: function () {{}},
      contains: function (c) {{ return this._set.has(c); }},
    }},
    children: [],
    innerHTML: "",
    textContent: "",
    value: "",
    hidden: false,
    disabled: false,
    scrollTop: 0,
    scrollHeight: 100,
    clientHeight: 100,
    _listeners: listeners,
    addEventListener: function (ev, fn) {{ listeners[ev] = listeners[ev] || []; listeners[ev].push(fn); }},
    setAttribute: function () {{}},
    getAttribute: function () {{ return null; }},
    removeAttribute: function () {{}},
    querySelector: function () {{ return null; }},
    querySelectorAll: function () {{ return []; }},
    appendChild: function (c) {{ return c; }},
    removeChild: function () {{}},
    closest: function () {{ return null; }},
    focus: function () {{ this._focused = true; }},
    click: function () {{}},
    scrollIntoView: function () {{}},
  }}, extra || {{}});
}}

const byId = {{}};
byId["dots-shell"] = makeEl("dots-shell", {{ dataset: {{ initialMission: "msn_A" }} }});
byId["dots-input"] = makeEl("dots-input");
byId["dots-stream"] = makeEl("dots-stream");
byId["dots-missions"] = makeEl("dots-missions");
byId["dots-composer-status"] = makeEl("dots-composer-status");

const documentMock = {{
  visibilityState: "visible",
  body: makeEl("body"),
  getElementById: function (id) {{
    if (!byId[id]) byId[id] = makeEl(id);
    return byId[id];
  }},
  querySelector: function () {{ return null; }},
  querySelectorAll: function () {{ return []; }},
  createElement: function (t) {{ return makeEl(t); }},
  addEventListener: function (ev, fn) {{ if (ev === "DOMContentLoaded") domReady = fn; }},
}};

const fetchMock = function (url) {{
  const u = String(url);
  if (u === "/api/dots/proactive/actions/accept") {{
    return new Promise((resolve) => {{
      resolveAcceptFetch = function () {{
        resolve({{
          ok: true,
          status: 200,
          headers: {{ get: () => "application/json" }},
          text: () => Promise.resolve(JSON.stringify({{
            accepted: true,
            action_type: "recall_shares",
            shares: [{{ share_id: "shr_A", title: "A攻略", mounted_rel_path: "sources/recalled_shr_A_note.md" }}],
          }})),
        }});
      }};
    }});
  }}
  let p = {{}};
  if (u === "/api/dots/missions") p = {{ missions: [{{ mission_id: "msn_A", title: "A" }}, {{ mission_id: "msn_B", title: "B" }}] }};
  if (u.startsWith("/api/dots/missions/")) p = {{ mission: {{ mission_id: "msn_B", title: "B", status: "CREATED", constraints: {{}} }}, events: [] }};
  if (u === "/api/dots/commitments") p = {{ commitments: [], action_feedback: [], enabled_channels: [] }};
  return Promise.resolve({{
    ok: true,
    status: 200,
    headers: {{ get: () => "application/json" }},
    text: () => Promise.resolve(JSON.stringify(p)),
  }});
}};

const sandbox = {{
  console,
  document: documentMock,
  fetch: fetchMock,
  EventSource: function () {{ return {{ addEventListener: function () {{}}, close: function () {{}}, readyState: 1 }}; }},
  addEventListener: function () {{}},
  removeEventListener: function () {{}},
  requestAnimationFrame: function (cb) {{ if (cb) cb(); return 1; }},
  cancelAnimationFrame: function () {{}},
  innerWidth: 1280,
  innerHeight: 800,
  setTimeout: function () {{ return 1; }},
  clearTimeout: function () {{}},
  setInterval: function () {{ return 1; }},
  clearInterval: function () {{}},
  localStorage: {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }},
  navigator: {{}},
  location: {{ pathname: "/wings", search: "" }},
  URLSearchParams,
  Date,
  Math,
  JSON,
  Promise,
  Error,
  encodeURIComponent,
}};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;

vm.runInNewContext(src, sandbox, {{ filename: "dots.js" }});
domReady();

(async () => {{
  await new Promise((r) => setImmediate(r));
  const clickHandler = byId["dots-stream"]._listeners.click[0];
  const missionClickHandler = byId["dots-missions"]._listeners.click[0];
  const resBox = makeEl();
  const statusPill = makeEl();
  const actWrap = makeEl();
  const card = makeEl();
  card.querySelector = (s) => (
    s === "[data-proactive-result]" ? resBox
      : s === "[data-proactive-status-pill]" ? statusPill
      : s === ".wings-proactive-actions" ? actWrap : null
  );
  const btn = makeEl();
  btn.dataset = {{
    proactiveAccept: "recall-a-only",
    proactiveType: "recall_shares",
    proactiveJson: JSON.stringify({{ share_ids: ["shr_A"] }}),
  }};
  btn.closest = (s) => (s === "[data-proactive-accept]" ? btn : s === "[data-proactive-card]" ? card : null);

  // Trigger recall in session A while fetch stays in flight
  clickHandler({{ target: btn }});
  await new Promise((r) => setImmediate(r));
  assert.ok(typeof resolveAcceptFetch === "function", "accept fetch must be in flight");

  // User switches to session B and types a draft BEFORE session A's recall resolves!
  const missionBBtn = makeEl();
  missionBBtn.dataset = {{ missionId: "msn_B" }};
  missionBBtn.closest = (s) => (s === "[data-mission-id]" ? missionBBtn : null);
  missionClickHandler({{ target: missionBBtn }});
  byId["dots-input"].value = "正在写给B的新草稿";

  resolveAcceptFetch();
  for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));

  assert.strictEqual(byId["dots-input"].value, "正在写给B的新草稿", "async recall from A must NEVER overwrite B draft");
  assert.ok(resBox.innerHTML.includes("未覆盖当前草稿"), "result badge should report safe non-overwrite mount");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    proc_p13 = subprocess.run(["node", "-e", node_p13], capture_output=True, text=True)
    assert proc_p13.returncode == 0, f"P1.3 Node draft-guard test failed:\n{proc_p13.stderr}\n{proc_p13.stdout}"
