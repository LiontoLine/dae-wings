# ruff: noqa: RUF001
"""Wave 2.4.1 Strict P0 Closure & Supporting Hardening Acceptance Suite.

Verifies every P0 vulnerability and supporting fix from the Wave 2.4 audit:
- P0.1: Real Node.js execution of `dots.js` (`DOMContentLoaded` + click delegation) confirms zero
  `elInput` references, `recall_shares` populates `inputBox.value` + calls `focus()` + refreshes files,
  and failed mounting NEVER increments `used_count`.
- P0.2: Cross-mission `recall_shares` authorizes and mounts source files read-only into
  `<target_mission>/sources/`, refuses symlinks, and a real `AgentLoop` reads the mounted file.
- P0.3: Per-`share_id` content read verification rejects `fs_list` and title parroting (`needs_review`),
  splits partial-read batches accurately (`processed` vs `needs_review`), and updates radar per item.
- P0.4: `PAUSED`/`WAITING_EVENT` share batches move to `paused` (NEVER `queued`) with zero auto-restart;
  `AWAITING_APPROVAL` preserves `share_batch_ids` through `approve_outbox`; `wait=True` normal chat
  drains queued shares after `COMPLETED`.
- Supporting: Per-channel retry deduplication (`exclude_channels`), reminder edit `reminder_version`
  optimistic lock, `.ics` `VALARM`, concurrent atomic `accept_action` + live replay hydration,
  honest `delivery_hint`, multi-event Chinese title slicing, mission-scoped `client_share_id`,
  `PATCH /commitments/{id}` `due_at` editing, multi-card rendering, `[不用了]` dismiss-all, and
  reload hydration in `dots.js`.
"""

from __future__ import annotations

import json
import subprocess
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
from daedalus.harness.channels import ChannelDispatcher, DeliveryReceipt, NotificationMessage
from daedalus.harness.commitment_parser import extract_commitment_candidates
from daedalus.harness.contracts import ActionRiskLevel, MissionConstraints, ToolResult, ToolSpec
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
        self.model = "fake-wave241"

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


def test_p0_1_real_dots_js_node_execution_multi_card_dismiss_all_and_reload_hydration(
    tmp_path: Path,
) -> None:
    """Execute actual `dots.js` in Node.js to prove P0.1 fix, multi-cards, dismiss-all, and hydration."""
    dots_js = Path(__file__).resolve().parents[2] / "src" / "daedalus" / "service" / "static" / "dots.js"
    source_text = dots_js.read_text(encoding="utf-8")
    assert "elInput" not in source_text, "undeclared elInput must not appear anywhere in dots.js"

    # Part A: Pure renderer exports -> multi-commitment cards, independent due_at/reminder_at, dismiss-all, reload hydration
    node_pure_script = f"""
const assert = require("assert");
const ui = require({json.dumps(str(dots_js))});

const evt = {{
  seq: 42,
  type: "proactive_opportunities",
  payload: {{
    opportunities: [
      {{
        action_key: "rem-1",
        action_type: "create_reminder",
        label: "提前一天提醒我",
        title: "提交材料",
        summary: "截止 2026-12-17 09:00",
        payload: {{
          title: "提交材料",
          due_at: "2026-12-17T01:00:00Z",
          reminder_at: "2026-12-16T09:00:00Z",
          checklist: ["身份证"],
          mission_id: "msn_1",
        }},
      }},
      {{
        action_key: "chk-1",
        action_type: "create_checklist",
        label: "保存材料清单",
        title: "提交材料",
        summary: "包含：身份证",
        payload: {{
          title: "提交材料",
          due_at: "2026-12-17T01:00:00Z",
          checklist: ["身份证"],
          mission_id: "msn_1",
        }},
      }},
      {{
        action_key: "rem-2",
        action_type: "create_reminder",
        label: "到点提醒我",
        title: "开会",
        summary: "截止 2026-12-18 20:00",
        payload: {{
          title: "开会",
          due_at: "2026-12-18T12:00:00Z",
          reminder_at: "2026-12-18T11:30:00Z",
          checklist: [],
          mission_id: "msn_1",
        }},
      }},
    ],
  }},
}};

const freshHtml = ui.renderTimelineEvent(evt);
const cardMatches = freshHtml.match(/class="wings-proactive-card"/g) || [];
assert.strictEqual(cardMatches.length, 2, "two distinct deadlines must render two separate cards");
assert.strictEqual((freshHtml.match(/data-proactive-due/g) || []).length, 2, "each commitment card has independent due_at");
assert.strictEqual((freshHtml.match(/data-proactive-time/g) || []).length, 2, "each reminder card has independent reminder_at");
assert.ok(freshHtml.includes("rem-1") && freshHtml.includes("chk-1"), "first card carries both action keys");
assert.ok(freshHtml.includes("data-proactive-dismiss-all"), "dismiss button carries all action keys for the card");

const hydratedHtml = ui.renderTimelineEvent(evt, {{
  commitments: [
    {{
      commitment_id: "cmt_done",
      title: "提交材料",
      due_at: "2026-12-17T01:00:00Z",
      status: "completed",
      reminder_status: "cancelled",
      mission_id: "msn_1",
    }},
  ],
  feedbackByKey: {{
    "rem-2": {{ action_key: "rem-2", status: "dismissed" }},
  }},
  enabledChannels: [],
}});
assert.ok(hydratedHtml.includes("✓ 已完成"), "reloaded completed commitment must not look pending");
assert.ok(hydratedHtml.includes("已跳过"), "reloaded dismissed opportunity must show skipped state");
assert.ok(!hydratedHtml.includes("待你确认"), "neither settled card should remain pending on reload");
"""
    proc_a = subprocess.run(["node", "-e", node_pure_script], capture_output=True, text=True)
    assert proc_a.returncode == 0, f"Node pure renderer check failed:\n{proc_a.stderr}\n{proc_a.stdout}"

    # Part B: Full DOMContentLoaded VM execution of dots.js -> click recall_shares & click dismiss-all
    node_vm_script = f"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync({json.dumps(str(dots_js))}, "utf8");
const apiCalls = [];
let domReady = null;

function makeEl(id, extra) {{
  const listeners = {{}};
  const attrs = {{}};
  const el = Object.assign({{
    id: id || "",
    dataset: {{}},
    style: {{}},
    classList: {{
      _set: new Set(),
      add: function (c) {{ this._set.add(c); }},
      remove: function (c) {{ this._set.delete(c); }},
      toggle: function (c, force) {{
        if (force === undefined) {{
          if (this._set.has(c)) this._set.delete(c); else this._set.add(c);
        }} else if (force) this._set.add(c); else this._set.delete(c);
      }},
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
    setAttribute: function (k, v) {{ attrs[k] = String(v); }},
    getAttribute: function (k) {{ return attrs[k] || null; }},
    removeAttribute: function (k) {{ delete attrs[k]; }},
    querySelector: function () {{ return null; }},
    querySelectorAll: function () {{ return []; }},
    appendChild: function (child) {{ this.children.push(child); return child; }},
    removeChild: function () {{}},
    closest: function () {{ return null; }},
    focus: function () {{ this._focused = true; }},
    click: function () {{}},
    scrollIntoView: function () {{}},
  }}, extra || {{}});
  return el;
}}

const elementsById = {{}};
const shell = makeEl("dots-shell", {{ dataset: {{ initialMission: "msn_travel_vm" }} }});
const inputBox = makeEl("dots-input");
const composerStatus = makeEl("dots-composer-status");
const elStream = makeEl("dots-stream");
elementsById["dots-shell"] = shell;
elementsById["dots-input"] = inputBox;
elementsById["dots-composer-status"] = composerStatus;
elementsById["dots-stream"] = elStream;

const documentMock = {{
  visibilityState: "visible",
  body: makeEl("body"),
  getElementById: function (id) {{
    if (!elementsById[id]) elementsById[id] = makeEl(id);
    return elementsById[id];
  }},
  querySelector: function () {{ return null; }},
  querySelectorAll: function () {{ return []; }},
  createElement: function (tag) {{ return makeEl(tag); }},
  addEventListener: function (ev, fn) {{ if (ev === "DOMContentLoaded") domReady = fn; }},
}};

const fetchMock = function (url, opts) {{
  const method = (opts && opts.method) || "GET";
  const body = opts && opts.body ? JSON.parse(opts.body) : null;
  apiCalls.push({{ url: String(url), method, body }});
  let payload = {{}};
  if (String(url).includes("/api/dots/missions/msn_travel_vm/files")) {{
    payload = {{ files: [{{ path: "sources/recalled_shr_1_note.md", name: "recalled_shr_1_note.md" }}] }};
  }} else if (String(url).includes("/api/dots/missions/msn_travel_vm")) {{
    payload = {{
      mission: {{ mission_id: "msn_travel_vm", title: "成都旅游", status: "CREATED", constraints: {{}} }},
      events: [],
      tainted: false,
    }};
  }} else if (String(url) === "/api/dots/missions") {{
    payload = {{ missions: [{{ mission_id: "msn_travel_vm", title: "成都旅游", status: "CREATED" }}] }};
  }} else if (String(url) === "/api/dots/proactive/actions/accept") {{
    payload = {{
      accepted: true,
      action_type: "recall_shares",
      shares: [{{
        share_id: "shr_1",
        title: "成都攻略",
        rel_path: "sources/orig_note.md",
        mounted_rel_path: "sources/recalled_shr_1_note.md",
      }}],
    }};
  }} else if (String(url) === "/api/dots/commitments") {{
    payload = {{ commitments: [], action_feedback: [], enabled_channels: [] }};
  }}
  return Promise.resolve({{
    ok: true,
    status: 200,
    headers: {{ get: function () {{ return "application/json"; }} }},
    text: function () {{ return Promise.resolve(JSON.stringify(payload)); }},
    json: function () {{ return Promise.resolve(payload); }},
  }});
}};

const sandbox = {{
  console,
  document: documentMock,
  fetch: fetchMock,
  EventSource: function () {{
    return {{ addEventListener: function () {{}}, close: function () {{}}, readyState: 1 }};
  }},
  addEventListener: function () {{}},
  removeEventListener: function () {{}},
  requestAnimationFrame: function (cb) {{
    if (typeof cb === "function") cb();
    return 1;
  }},
  cancelAnimationFrame: function () {{}},
  innerWidth: 1280,
  innerHeight: 800,
  setTimeout: function () {{ return 1; }},
  clearTimeout: function () {{}},
  setInterval: function () {{ return 1; }},
  clearInterval: function () {{}},
  localStorage: {{ getItem: function () {{ return null; }}, setItem: function () {{}}, removeItem: function () {{}} }},
  navigator: {{}},
  location: {{ pathname: "/wings", search: "" }},
  URLSearchParams: URLSearchParams,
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
assert.ok(typeof domReady === "function", "DOMContentLoaded handler must register");
domReady();

(async () => {{
  await new Promise((r) => setImmediate(r));
  const clickHandlers = elStream._listeners.click || [];
  assert.ok(clickHandlers.length >= 1, "elStream click handler must register");

  const statusPill = makeEl();
  const resBox = makeEl();
  const actWrap = makeEl();
  const proCard = makeEl();
  proCard.querySelector = function (sel) {{
    if (sel === "[data-proactive-result]") return resBox;
    if (sel === "[data-proactive-status-pill]") return statusPill;
    if (sel === ".wings-proactive-actions") return actWrap;
    return null;
  }};
  const recallBtn = makeEl();
  recallBtn.dataset = {{
    proactiveAccept: "recall_key_1",
    proactiveType: "recall_shares",
    proactiveJson: JSON.stringify({{ share_ids: ["shr_1"] }}),
  }};
  recallBtn.closest = function (sel) {{
    if (sel === "[data-proactive-accept]") return recallBtn;
    if (sel === "[data-proactive-card]") return proCard;
    return null;
  }};

  clickHandlers[0]({{ target: recallBtn }});
  for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));

  const acceptCall = apiCalls.find((c) => c.url === "/api/dots/proactive/actions/accept");
  assert.ok(acceptCall, "recall_shares accept API must be called");
  assert.strictEqual(acceptCall.body.payload.mission_id, "msn_travel_vm");
  assert.ok(
    inputBox.value.includes("sources/recalled_shr_1_note.md"),
    "inputBox.value must be populated with mounted_rel_path: " + inputBox.value
  );
  assert.strictEqual(inputBox._focused, true, "inputBox.focus() must be called without ReferenceError");
  assert.ok(
    apiCalls.some((c) => c.url === "/api/dots/missions/msn_travel_vm/files"),
    "refreshWorkspaceFiles must be triggered after mounting"
  );

  // Also test [不用了] dismiss-all dispatches both action_keys
  const dismissBtn = makeEl();
  dismissBtn.dataset = {{
    proactiveDismiss: "k_rem",
    proactiveType: "create_reminder",
    proactiveDismissAll: JSON.stringify([
      {{ action_key: "k_rem", action_type: "create_reminder" }},
      {{ action_key: "k_chk", action_type: "create_checklist" }},
    ]),
  }};
  dismissBtn.closest = function (sel) {{
    if (sel === "[data-proactive-dismiss]") return dismissBtn;
    if (sel === "[data-proactive-card]") return proCard;
    return null;
  }};
  clickHandlers[0]({{ target: dismissBtn }});
  for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));

  const dismissedKeys = apiCalls
    .filter((c) => c.url === "/api/dots/proactive/actions/dismiss")
    .map((c) => c.body.action_key);
  assert.deepStrictEqual(dismissedKeys.sort(), ["k_chk", "k_rem"]);
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    proc_b = subprocess.run(["node", "-e", node_vm_script], capture_output=True, text=True)
    assert proc_b.returncode == 0, f"Node VM click execution failed:\n{proc_b.stderr}\n{proc_b.stdout}"

    # Part C: Failed mount MUST raise before mark_used() so used_count stays 0!
    ws = tmp_path / "ws_mount_fail"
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
            travel = rt.create_mission(title="成都旅游", objective="travel")
            sh = rt.handle_mobile_share(
                title="成都秘境攻略",
                text="青城山后山徒步路线。",
                filename="qingcheng.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            # Delete source file on disk before recall -> mount fails!
            (ws / "dots_missions" / inbox.mission_id / "sources" / "qingcheng.md").unlink()
            with pytest.raises(ProactiveActionError):
                rt.accept_proactive_action(
                    action_type="recall_shares",
                    action_key="recall-broken",
                    payload={"share_ids": [sh["share_id"]], "mission_id": travel.mission_id},
                )
            live_sh = rt.shares.get_shares_by_ids([sh["share_id"]])[0]
            assert live_sh.used_count == 0
        finally:
            rt.close()


def test_p0_2_cross_mission_share_mount_and_real_agent_loop_read(tmp_path: Path) -> None:
    """Recall mounts ShareItem read-only into target mission sources/, blocks symlinks, and AgentLoop reads it."""
    ws = tmp_path / "ws_cross_mount"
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
            travel = rt.create_mission(title="成都旅游规划", objective="做两日行程")
            sh = rt.handle_mobile_share(
                title="宽窄巷子预算笔记",
                text="秘钥代号-CHENGDU-9527，人均串串 180 元。",
                filename="kz_budget.md",
                source_app="小红书",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            sid = sh["share_id"]

            # Symlink source file must be rejected cleanly without updating used_count
            sym_sh = rt.handle_mobile_share(
                title="符号链接测试",
                text="ok",
                filename="sym_src.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            sym_path = ws / "dots_missions" / inbox.mission_id / "sources" / "sym_src.md"
            outside_secret = tmp_path / "outside.txt"
            outside_secret.write_text("SECRET_OUTSIDE", encoding="utf-8")
            sym_path.unlink()
            sym_path.symlink_to(outside_secret)
            with pytest.raises(ProactiveActionError, match="符号链接"):
                rt.accept_proactive_action(
                    action_type="recall_shares",
                    action_key="recall-sym",
                    payload={"share_ids": [sym_sh["share_id"]], "mission_id": travel.mission_id},
                )
            assert rt.shares.get_shares_by_ids([sym_sh["share_id"]])[0].used_count == 0

            # Real cross-mission mount into `travel`
            acc = rt.accept_proactive_action(
                action_type="recall_shares",
                action_key="recall-travel-1",
                payload={"share_ids": [sid], "mission_id": travel.mission_id},
            )
            mounted_rel = acc["shares"][0]["mounted_rel_path"]
            assert mounted_rel.startswith("sources/recalled_")
            assert acc["shares"][0]["mounted"] is True
            assert acc["shares"][0]["used_count"] == 1

            mounted_file = ws / "dots_missions" / travel.mission_id / mounted_rel
            assert mounted_file.is_file()
            mounted_text = mounted_file.read_text(encoding="utf-8")
            assert sid in mounted_text and "CHENGDU-9527" in mounted_text

            # Now a real AgentLoop in `travel` reads the mounted file with `fs_read`!
            observed_contents: list[str] = []
            read_model = _ScriptedModel(
                [
                    {
                        "action": "tool_calls",
                        "thought": "read mounted source",
                        "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": mounted_rel}}],
                    },
                    {
                        "action": "final",
                        "thought": "done",
                        "answer": "已依据挂载的宽窄巷子预算笔记安排行程（代号 CHENGDU-9527，人均180元）。",
                    },
                ]
            )
            rt.set_model_factory(lambda: read_model)
            chat = rt.run_chat(travel.mission_id, message=f"请阅读 {mounted_rel}", wait=True)
            assert chat["result"]["status"] == "COMPLETED"
            for tr in chat["result"]["traces"]:
                for tres in tr["tool_results"]:
                    if tres.get("tool_name") == "fs_read" and tres.get("ok"):
                        observed_contents.append(str(tres.get("output") or ""))
            assert any("CHENGDU-9527" in out for out in observed_contents)
        finally:
            rt.close()


def test_p0_3_per_share_content_read_verification_rejects_fs_list_and_title_parroting(
    tmp_path: Path,
) -> None:
    """Enforce per-`share_id` `fs_read`/`source_read` proof; reject `fs_list`, parroting, and unread batch peers."""
    ws = tmp_path / "ws_p03_verify"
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
            s1 = rt.handle_mobile_share(
                title="美食A",
                text="内容A",
                filename="a_food.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            s2 = rt.handle_mobile_share(
                title="交通B",
                text="内容B",
                filename="b_traffic.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            s3 = rt.handle_mobile_share(
                title="住宿C",
                text="内容C",
                filename="c_hotel.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            id1, id2, id3 = s1["share_id"], s2["share_id"], s3["share_id"]

            # Case 1: fs_list ONLY -> all 3 MUST be `needs_review` + radar `attention`
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "list only",
                            "tool_calls": [{"tool_name": "fs_list", "arguments": {"path": "sources"}}],
                        },
                        {"action": "final", "thought": "done", "answer": "美食A、交通B、住宿C 都看过了。"},
                    ]
                )
            )
            res_list = rt.run_chat(inbox.mission_id, message="整理全部", wait=True, share_batch_ids=(id1, id2, id3))
            assert res_list["result"]["status"] == "COMPLETED"
            for sid in (id1, id2, id3):
                assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "needs_review"
                assert rt.radar.get_item(f"ingest:{sid}")["status"] == "attention"

            # Case 2: Title parroting with 0 tool calls -> MUST still be `needs_review`!
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [{"action": "final", "thought": "parrot", "answer": "a_food.md b_traffic.md c_hotel.md 已整理"}]
                )
            )
            rt.run_chat(inbox.mission_id, message="再说一遍", wait=True, share_batch_ids=(id1, id2, id3))
            for sid in (id1, id2, id3):
                assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "needs_review"

            # Case 3: Read ONLY #1 out of 3 -> #1 `processed`+`completed`, #2 & #3 `needs_review`+`attention`!
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "read only #1",
                            "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/a_food.md"}}],
                        },
                        {"action": "final", "thought": "partial", "answer": "只读了第一份。"},
                    ]
                )
            )
            rt.run_chat(inbox.mission_id, message="只读第一份", wait=True, share_batch_ids=(id1, id2, id3))
            assert rt.shares.get_shares_by_ids([id1])[0].processing_status == "processed"
            assert rt.radar.get_item(f"ingest:{id1}")["status"] == "completed"
            for unread_id in (id2, id3):
                assert rt.shares.get_shares_by_ids([unread_id])[0].processing_status == "needs_review"
                assert rt.radar.get_item(f"ingest:{unread_id}")["status"] == "attention"

            # Case 4: Read remaining #2 & #3 -> both transition to `processed` + `completed`!
            rt.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "read rest",
                            "tool_calls": [
                                {"tool_name": "fs_read", "arguments": {"path": "sources/b_traffic.md"}},
                                {"tool_name": "fs_read", "arguments": {"path": "sources/c_hotel.md"}},
                            ],
                        },
                        {"action": "final", "thought": "done", "answer": "全部读完。"},
                    ]
                )
            )
            rt.run_chat(inbox.mission_id, message="补读剩余两份", wait=True, share_batch_ids=(id2, id3))
            for sid in (id2, id3):
                assert rt.shares.get_shares_by_ids([sid])[0].processing_status == "processed"
                assert rt.radar.get_item(f"ingest:{sid}")["status"] == "completed"
        finally:
            rt.close()


def test_p0_4_paused_and_approval_share_lifecycle_and_sync_wait_drain(tmp_path: Path) -> None:
    """PAUSED shares do not auto-restart; AWAITING_APPROVAL inherits share_batch_ids; wait=True drains queue."""
    # Part A: User pauses running share batch -> share stays `paused`, NO queued self-restart!
    ws_pause = tmp_path / "ws_p04_pause"
    ws_pause.mkdir()
    pause_gate = threading.Event()
    pause_model = _ScriptedModel(
        [
            {"action": "final", "thought": "finished turn after pause signal", "answer": "收到暂停信号"},
        ],
        gate=pause_gate,
    )
    with EventStore(ws_pause / "events.db") as store_p:
        rt_p = DotsRuntime(
            store=store_p,
            workspace_root=ws_pause,
            identity=OwnerRegistry(store_p),
            model_factory=lambda: pause_model,
        )
        try:
            sh = rt_p.handle_mobile_share(
                title="暂停测试分享",
                text="测试暂停后不会无限循环自启动。",
                filename="pause_test.md",
                auto_chat=True,
            )
            sid = sh["share_id"]
            mid = sh["mission_id"]

            # Wait briefly until background run started & hits pause_gate, then user pauses mission
            deadline = time.time() + 3.0
            while time.time() < deadline and pause_model.calls < 1:
                time.sleep(0.02)
            rt_p.pause_mission(mid, actor="owner", reason="user_paused_during_share")
            pause_gate.set()

            deadline = time.time() + 4.0
            while time.time() < deadline:
                cur = rt_p.shares.get_shares_by_ids([sid])[0]
                if cur.processing_status == "paused":
                    break
                time.sleep(0.05)

            time.sleep(0.2)
            final_s = rt_p.shares.get_shares_by_ids([sid])[0]
            assert final_s.processing_status == "paused"
            assert pause_model.calls == 1, f"expected zero restart after PAUSED, saw {pause_model.calls} calls"
            # Another inbound share while paused stays `queued` and refuses to awaken paused mission
            sh_extra = rt_p.handle_mobile_share(
                title="暂停期间新分享",
                text="等待恢复后再处理。",
                mission_id=mid,
                auto_chat=True,
            )
            assert sh_extra["dispatched"] is False
            assert rt_p.shares.get_shares_by_ids([sh_extra["share_id"]])[0].processing_status == "queued"
            assert pause_model.calls == 1
        finally:
            rt_p.close()

    # Part B: AWAITING_APPROVAL -> `awaiting_approval` -> `approve_outbox` preserves `share_batch_ids` -> settles!
    ws_appr = tmp_path / "ws_p04_appr"
    ws_appr.mkdir()
    with EventStore(ws_appr / "events.db") as store_a:
        rt_a = DotsRuntime(
            store=store_a,
            workspace_root=ws_appr,
            identity=OwnerRegistry(store_a),
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            rt_a.register_tool_plugin(
                lambda reg, _m: reg.register(
                    ToolSpec(
                        name="ext_send",
                        description="External mutating send.",
                        risk_level=ActionRiskLevel.EXTERNAL_MUTATING,
                        input_schema={
                            "type": "object",
                            "properties": {"msg": {"type": "string"}},
                            "required": ["msg"],
                        },
                    ),
                    lambda args: ToolResult(call_id="", tool_name="ext_send", ok=True, output="sent"),
                )
            )
            inbox = rt_a.create_mission(
                title="📱 手机分享收件箱",
                objective="inbox",
                constraints=MissionConstraints(
                    allowed_tools=("ext_send", "fs_read", "fs_list", "fs_write")
                ),
            )
            sh_ap = rt_a.handle_mobile_share(
                title="需签批同步笔记",
                text="同步核心决定到外部。",
                filename="appr_share.md",
                mission_id=inbox.mission_id,
                auto_chat=False,
            )
            ap_sid = sh_ap["share_id"]
            rt_a.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "park for approval first",
                            "tool_calls": [{"tool_name": "ext_send", "arguments": {"msg": "hi"}}],
                        }
                    ]
                )
            )
            park_res = rt_a.run_chat(
                inbox.mission_id,
                message="整理并发送",
                wait=True,
                share_batch_ids=(ap_sid,),
            )
            assert park_res["result"]["status"] == "AWAITING_APPROVAL"
            assert rt_a.shares.get_shares_by_ids([ap_sid])[0].processing_status == "awaiting_approval"

            pending = rt_a.list_approvals(mission_id=inbox.mission_id, status="AWAITING_APPROVAL")
            assert len(pending) == 1
            outbox_id = pending[0]["outbox_id"]

            rt_a.set_model_factory(
                lambda: _ScriptedModel(
                    [
                        {
                            "action": "tool_calls",
                            "thought": "read share file after approval",
                            "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/appr_share.md"}}],
                        },
                        {"action": "final", "thought": "done", "answer": "签批后已读取分享并同步完成。"},
                    ]
                )
            )
            resumed = rt_a.approve_outbox(outbox_id, approved_by="owner", auto_resume=True, wait=True)
            assert resumed["resumed"]["result"]["status"] == "COMPLETED"
            assert rt_a.shares.get_shares_by_ids([ap_sid])[0].processing_status == "processed"
            assert rt_a.radar.get_item(f"ingest:{ap_sid}")["status"] == "completed"
        finally:
            rt_a.close()

    # Part C: Synchronous `wait=True` normal chat holds inbox busy while share arrives -> drains after `COMPLETED`!
    ws_sync = tmp_path / "ws_p04_sync"
    ws_sync.mkdir()
    sync_gate = threading.Event()
    sync_started = threading.Event()

    class _SyncThenShareModel:
        def __init__(self) -> None:
            self.calls = 0
            self.model = "fake-sync-drain"

        def complete(self, _messages: list[Message], **_kwargs: Any) -> Completion:
            self.calls += 1
            if self.calls == 1:
                sync_started.set()
                sync_gate.wait(timeout=5.0)
                payload = {"action": "final", "thought": "sync done", "answer": "同步聊天已结束"}
            elif self.calls == 2:
                payload = {
                    "action": "tool_calls",
                    "thought": "read sync queued share",
                    "tool_calls": [{"tool_name": "fs_read", "arguments": {"path": "sources/sync_q.md"}}],
                }
            else:
                payload = {"action": "final", "thought": "done", "answer": "已读完排队分享"}
            return Completion(text=json.dumps(payload), model=self.model, prompt_tokens=10, completion_tokens=10)

    sync_model = _SyncThenShareModel()
    with EventStore(ws_sync / "events.db") as store_s:
        rt_s = DotsRuntime(
            store=store_s,
            workspace_root=ws_sync,
            identity=OwnerRegistry(store_s),
            model_factory=lambda: sync_model,
        )
        try:
            inbox = rt_s.create_mission(title="📱 手机分享收件箱", objective="inbox")
            holder: dict[str, Any] = {}

            def _run_sync() -> None:
                holder["out"] = rt_s.run_chat(inbox.mission_id, message="同步对话", wait=True)

            t = threading.Thread(target=_run_sync, daemon=True)
            t.start()
            assert sync_started.wait(timeout=3.0)

            sh_q = rt_s.handle_mobile_share(
                title="同步期间入队分享",
                text="等待同步对话结束后自动消化。",
                filename="sync_q.md",
                mission_id=inbox.mission_id,
                auto_chat=True,
            )
            assert sh_q["dispatched"] is False and sh_q["processing_status"] == "queued"

            sync_gate.set()
            t.join(timeout=5.0)
            assert holder["out"]["result"]["status"] == "COMPLETED"

            deadline = time.time() + 5.0
            while time.time() < deadline:
                cur = rt_s.shares.get_shares_by_ids([sh_q["share_id"]])[0]
                if cur.processing_status == "processed":
                    break
                time.sleep(0.05)
            assert rt_s.shares.get_shares_by_ids([sh_q["share_id"]])[0].processing_status == "processed"
        finally:
            rt_s.close()


def test_supporting_channel_dedup_version_guard_valarm_atomic_idempotency_and_multiclause_parser(
    tmp_path: Path,
) -> None:
    """Verifies supporting Wave 2.4.1 reliability & UX updates end to end."""
    # 1. Multi-event parser preserves separate clause titles & deadlines
    ref_now = datetime(2026, 12, 16, 7, 50, 0, tzinfo=UTC)
    cands = extract_commitment_candidates(
        "明天上午九点交材料，后天晚上八点开会",
        now_dt=ref_now,
        timezone_name="Asia/Shanghai",
    )
    assert len(cands) == 2
    assert "材料" in cands[0]["title"] and "开会" not in cands[0]["title"]
    assert "开会" in cands[1]["title"]
    assert cands[0]["due_at"] != cands[1]["due_at"]

    # 2. Multi-channel retry deduplication + reminder_version optimistic lock + `.ics` VALARM
    class _CountingOkChannel:
        def __init__(self, name: str) -> None:
            self.name = name
            self.enabled = True
            self.sent_count = 0

        def send(self, _msg: NotificationMessage) -> DeliveryReceipt:
            self.sent_count += 1
            return DeliveryReceipt(channel_name=self.name, ok=True, detail="ok")

    class _OnceFailChannel:
        def __init__(self, name: str) -> None:
            self.name = name
            self.enabled = True
            self.fail_next = True
            self.sent_count = 0

        def send(self, _msg: NotificationMessage) -> DeliveryReceipt:
            self.sent_count += 1
            if self.fail_next:
                self.fail_next = False
                return DeliveryReceipt(channel_name=self.name, ok=False, detail="timeout")
            return DeliveryReceipt(channel_name=self.name, ok=True, detail="recovered")

    ws = tmp_path / "ws_supporting"
    ws.mkdir()
    mac_ch = _CountingOkChannel("macos")
    hook_ch = _OnceFailChannel("webhook")
    channels = ChannelDispatcher([mac_ch, hook_ch])  # type: ignore[list-item]

    with EventStore(ws / "events.db") as store:
        rt = DotsRuntime(
            store=store,
            workspace_root=ws,
            identity=OwnerRegistry(store),
            channels=channels,
            model_factory=lambda: _ScriptedModel([]),
        )
        try:
            t0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC)
            due_dt = "2026-12-16T12:00:00Z"
            rem_dt = "2026-12-16T09:59:00Z"
            acc = rt.accept_proactive_action(
                action_type="create_reminder",
                action_key="k-valarm-1",
                payload={"title": "提交报销单", "due_at": due_dt, "reminder_at": rem_dt},
            )
            assert acc["has_external_channel"] is True
            assert "到点通知你" in acc["delivery_hint"]
            assert "BEGIN:VALARM" in acc["ics"] and "TRIGGER:-PT121M" in acc["ics"]

            cid = acc["commitment"]["commitment_id"]
            # Tick #1: macOS succeeds, webhook fails -> retryable with reminder_delivered_channels=["macos"]
            rt.triggers.tick(now_iso="2026-12-16T10:00:00Z")
            c_mid = rt.proactive.get_commitment(cid)
            assert c_mid is not None and c_mid.reminder_status == "retryable"
            assert c_mid.reminder_delivered_channels == ("macos",)
            assert mac_ch.sent_count == 1 and hook_ch.sent_count == 1

            # Tick #2 (+65s): macOS MUST BE SKIPPED (still sent_count == 1), webhook succeeds -> `delivered`!
            rt.triggers.tick(now_iso="2026-12-16T10:01:05Z")
            c_done = rt.proactive.get_commitment(cid)
            assert c_done is not None and c_done.reminder_status == "delivered"
            assert mac_ch.sent_count == 1, f"macOS duplicated! count={mac_ch.sent_count}"
            assert hook_ch.sent_count == 2

            # Version lock: claim reminder -> user edits reminder_at (bumps version) -> stale outcome is ignored!
            c2 = rt.create_commitment(title="版本冲突测试", due_at=due_dt, reminder_at=rem_dt)
            c2_id = c2["commitment_id"]
            claimed = rt.proactive.claim_due_reminders(now_dt=t0)
            target = next(c for c in claimed if c.commitment_id == c2_id)
            old_ver = target.reminder_version
            new_rem = "2026-12-16T11:30:00Z"
            edited = rt.update_commitment(c2_id, due_at="2026-12-16T13:00:00Z", reminder_at=new_rem)
            assert edited["reminder_version"] == old_ver + 1
            assert edited["reminder_status"] == "scheduled"

            # Stale worker tries to write `retryable` with old_ver -> must NOT clobber edited schedule!
            rt.proactive.record_reminder_outcome(
                c2_id,
                outcome="retryable",
                error="stale_failure",
                expected_version=old_ver,
            )
            after_stale = rt.proactive.get_commitment(c2_id)
            assert after_stale is not None
            assert after_stale.reminder_status == "scheduled"
            assert after_stale.reminder_at == new_rem
            assert after_stale.due_at == "2026-12-16T13:00:00Z"

            # Mission-scoped client_share_id: same client_share_id across different missions stays distinct
            m1 = rt.create_mission(title="M1", objective="1")
            m2 = rt.create_mission(title="M2", objective="2")
            s_m1 = rt.handle_mobile_share(
                title="同客户端ID-1",
                text="内容一",
                mission_id=m1.mission_id,
                client_share_id="dup-cid-42",
                auto_chat=False,
            )
            s_m2 = rt.handle_mobile_share(
                title="同客户端ID-2",
                text="内容二",
                mission_id=m2.mission_id,
                client_share_id="dup-cid-42",
                auto_chat=False,
            )
            assert s_m1["share_id"] != s_m2["share_id"]
        finally:
            rt.close()

    # 3. Concurrent atomic idempotency + live status replay hydration + honest no-channel hint + HTTP contract
    ws_http = tmp_path / "ws_http_p0"
    app = create_app(Settings(workspace=WorkspaceSettings(root=str(ws_http))))
    with TestClient(app) as client:
        rt_h: DotsRuntime = app.state.daedalus.dots
        # No external channels enabled in fresh TestClient app -> honest `has_external_channel=False`
        barrier = threading.Barrier(4)
        payload = {
            "title": "并发幂等提醒",
            "due_at": (datetime.now(UTC) + timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reminder_at": (datetime.now(UTC) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

        def _worker() -> dict[str, Any]:
            barrier.wait(timeout=3.0)
            return rt_h.accept_proactive_action(
                action_type="create_reminder",
                action_key="concurrent-same-key",
                payload=payload,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(_worker) for _ in range(4)]
            results = [f.result(timeout=5.0) for f in futs]

        created_ids = {r["commitment"]["commitment_id"] for r in results}
        assert len(created_ids) == 1
        assert sum(1 for r in results if r.get("idempotent_replay")) == 3
        only_id = next(iter(created_ids))
        first_non_replay = next(r for r in results if not r.get("idempotent_replay"))
        assert first_non_replay["has_external_channel"] is False
        assert "未启用" in first_non_replay["delivery_hint"]

        # Complete the commitment, then replay `action_key` -> must reflect live `completed` status!
        patch_res = client.patch(
            f"/api/dots/commitments/{only_id}",
            json={"status": "completed", "due_at": "2026-12-20T10:00:00Z"},
        )
        assert patch_res.status_code == 200
        assert patch_res.json()["commitment"]["status"] == "completed"
        assert patch_res.json()["commitment"]["due_at"] == "2026-12-20T10:00:00Z"

        replayed = rt_h.accept_proactive_action(
            action_type="create_reminder",
            action_key="concurrent-same-key",
            payload=payload,
        )
        assert replayed.get("idempotent_replay") is True
        assert replayed["commitment"]["status"] == "completed"

        list_res = client.get("/api/dots/commitments")
        assert list_res.status_code == 200
        body = list_res.json()
        assert "action_feedback" in body and "enabled_channels" in body
        assert any(fb["action_key"] == "concurrent-same-key" for fb in body["action_feedback"])
