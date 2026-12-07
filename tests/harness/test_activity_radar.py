# ruff: noqa: RUF001
"""End-to-end tests for Local/Remote Git + Local Agent Activity Radar,
Floating Observer Orb UI contracts, and Yesterday Full Daily Review Report.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from daedalus.config import Settings, WorkspaceSettings
from daedalus.harness.radar import ActivityRadar, local_day_iso
from daedalus.service.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "daedalus" / "service" / "static"


def _git(cwd: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return proc.stdout.strip()


def _init_git_with_remote(base: Path) -> tuple[Path, Path, Path]:
    bare = base / "remote.git"
    bare.mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)

    local_repo = base / "work-repo"
    subprocess.run(["git", "clone", str(bare), str(local_repo)], check=True, capture_output=True)
    (local_repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(local_repo, "add", "README.md")
    yesterday_dt = (datetime.now().astimezone() - timedelta(days=1)).replace(
        hour=15, minute=20, second=0, microsecond=0
    )
    y_iso = yesterday_dt.isoformat()
    _git(
        local_repo,
        "commit",
        "-m",
        "feat: deliver yesterday summary pipeline",
        env_extra={"GIT_AUTHOR_DATE": y_iso, "GIT_COMMITTER_DATE": y_iso},
    )
    _git(local_repo, "push", "-u", "origin", "main")

    peer_repo = base / "peer-repo"
    subprocess.run(["git", "clone", str(bare), str(peer_repo)], check=True, capture_output=True)
    return bare, local_repo, peer_repo


def test_radar_captures_local_git_remote_git_and_cleans_stale_wip(tmp_path: Path) -> None:
    """Verify local WIP + commits (yesterday/today) + unpushed + remote unpulled detection + noise filtering."""
    _, local_repo, peer_repo = _init_git_with_remote(tmp_path)

    # Create 1 noise file (.DS_Store) and 1 real uncommitted edit + 1 today local unpushed commit
    (local_repo / ".DS_Store").write_text("junk", encoding="utf-8")
    (local_repo / ".daedalus").mkdir()
    (local_repo / ".daedalus" / "state.db").write_text("internal", encoding="utf-8")

    (local_repo / "today_report.md").write_text("v1\n", encoding="utf-8")
    _git(local_repo, "add", "today_report.md")
    today_iso = datetime.now().astimezone().replace(microsecond=0).isoformat()
    _git(
        local_repo,
        "commit",
        "-m",
        "feat: draft today executive notes",
        env_extra={"GIT_AUTHOR_DATE": today_iso, "GIT_COMMITTER_DATE": today_iso},
    )

    # Uncommitted WIP on local_repo
    (local_repo / "draft_wip.py").write_text("print('wip')\n", encoding="utf-8")

    # Peer pushes an unseen commit to bare remote
    (peer_repo / "remote_update.md").write_text("remote teammate change\n", encoding="utf-8")
    _git(peer_repo, "add", "remote_update.md")
    _git(
        peer_repo,
        "commit",
        "-m",
        "docs: publish remote API checklist",
        env_extra={
            "GIT_AUTHOR_DATE": (datetime.now().astimezone() - timedelta(days=1)).replace(
                hour=18, minute=0, second=0, microsecond=0
            ).isoformat(),
            "GIT_COMMITTER_DATE": (datetime.now().astimezone() - timedelta(days=1)).replace(
                hour=18, minute=0, second=0, microsecond=0
            ).isoformat(),
        },
    )
    _git(peer_repo, "push", "origin", "main")

    radar = ActivityRadar(tmp_path / "ws")
    try:
        src = radar.add_source(kind="git_repo", label="work-repo", path=str(local_repo), fetch_remote=True)
        assert src["fetch_remote"] is True

        scan_res = radar.scan(include_remote=True)
        assert scan_res["scanned_sources"] == 1
        assert scan_res["errors"] == []

        items = radar.list_items()
        # Local WIP (running), Local ahead (pending_sync), Yesterday commit, Today commit, Remote unseen (attention)
        assert any(
            it["source_kind"] == "local_git" and it["status"] == "running" and "draft_wip.py" in it["deliverables"]
            for it in items
        )
        assert not any(
            ".DS_Store" in it["deliverables"] or ".daedalus/state.db" in it["deliverables"]
            for it in items
        )
        assert any(it["source_kind"] == "local_git" and it["status"] == "pending_sync" for it in items)
        assert any(
            it["source_kind"] == "local_git"
            and it["day_iso"] == local_day_iso(-1)
            and "deliver yesterday summary pipeline" in it["title"]
            for it in items
        )
        assert any(
            it["source_kind"] == "remote_git"
            and it["status"] == "attention"
            and "publish remote API checklist" in it["title"]
            for it in items
        )

        # Clean WIP -> stale running WIP must disappear cleanly on next scan
        (local_repo / "draft_wip.py").unlink()
        radar.scan(include_remote=False)
        items_after = radar.list_items()
        assert not any(it["item_id"].startswith("git_wip:") for it in items_after)
    finally:
        radar.close()


def test_radar_captures_local_agent_task_summaries_and_filters_noise(tmp_path: Path) -> None:
    """Verify Antigravity + Claude/Codex JSONL parsing, running state, deliverables, noise filter & scrubbing."""
    agent_root = tmp_path / "agent_logs"

    # 1. Antigravity style running session with write_file deliverable & leaked sk- secret
    agy_log = agent_root / "conv_123" / ".system_generated" / "logs" / "transcript.jsonl"
    agy_log.parent.mkdir(parents=True)
    rows = [
        {"role": "user", "content": "<USER_REQUEST>整理昨天客户会议纪要并输出 Markdown 草稿 sk-secretkey1234567890</USER_REQUEST>"},
        {
            "role": "assistant",
            "content": "已提取 3 条核心决策并开始写入草稿。",
            "tool_calls": [{"name": "write_file", "arguments": {"Path": "/tmp/ws/drafts/client-minutes.md"}}],
        },
    ]
    agy_log.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")

    # 2. Yesterday completed Claude Code / Codex style JSONL
    claude_log = agent_root / "proj_alpha" / "session_yesterday.jsonl"
    claude_log.parent.mkdir(parents=True)
    y_rows = [
        {"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": "重构登录鉴权中间件并补齐单测"}]}},
        {
            "type": "assistant",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "name": "Edit", "input": {"file_path": "src/auth.py"}},
                    {"type": "text", "text": "已完成 auth.py 重构与测试通过。"},
                ],
            },
        },
    ]
    claude_log.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in y_rows), encoding="utf-8")
    yesterday_ts = time.time() - 86400
    os.utime(claude_log, (yesterday_ts, yesterday_ts))

    # 3. Trivial short ping noise (<8 chars, no deliverables) -> MUST be filtered out!
    noise_log = agent_root / "proj_alpha" / "tiny_ping.jsonl"
    noise_log.write_text(json.dumps({"role": "user", "content": "hi"}), encoding="utf-8")

    radar = ActivityRadar(
        tmp_path / "ws",
        scrubber=lambda s: s.replace("sk-secretkey1234567890", "[REDACTED]"),
    )
    try:
        radar.add_source(kind="agent_dir", label="本机编码助手", path=str(agent_root), agent_type="auto")
        radar.scan()
        items = radar.list_items(source_kind="local_agent")
        assert len(items) == 2, f"expected 2 meaningful agent tasks (noise filtered), got: {items}"

        running_item = next(it for it in items if "整理昨天客户会议纪要" in it["title"])
        assert running_item["status"] == "running"
        assert "client-minutes.md" in running_item["deliverables"]
        assert "sk-secretkey1234567890" not in json.dumps(running_item, ensure_ascii=False)

        y_item = next(it for it in items if "重构登录鉴权中间件" in it["title"])
        assert y_item["status"] == "completed"
        assert y_item["day_iso"] == local_day_iso(-1)
        assert "auth.py" in y_item["deliverables"]
    finally:
        radar.close()


def test_radar_http_api_promote_and_yesterday_daily_report(tmp_path: Path) -> None:
    """Verify /api/dots/radar/* endpoints, promote->mission creation, and yesterday-only daily report."""
    _, local_repo, _ = _init_git_with_remote(tmp_path)
    settings = Settings(workspace=WorkspaceSettings(root=str(tmp_path / "ws")))
    app = create_app(settings)

    with TestClient(app) as client:
        # 1. Add Git repo source via HTTP API (triggers immediate local scan)
        add_resp = client.post(
            "/api/dots/radar/sources",
            json={
                "kind": "git_repo",
                "label": "demo-repo",
                "path": str(local_repo),
                "fetch_remote": False,
            },
        )
        assert add_resp.status_code == 201
        src_id = add_resp.json()["source"]["source_id"]

        # 2. Ingest a local agent deliverable from yesterday & one from today
        y_day = local_day_iso(-1)
        t_day = local_day_iso(0)
        ing_y = client.post(
            "/api/dots/radar/ingest",
            json={
                "title": "昨日接口性能分析",
                "summary": "定位慢查询并优化索引",
                "status": "completed",
                "outcome": "已输出 perf-notes.md",
                "deliverables": ["perf-notes.md"],
                "source_kind": "local_agent",
                "source_label": "Codex",
                "day": y_day,
            },
        )
        assert ing_y.status_code == 201
        ing_y_id = ing_y.json()["item"]["item_id"]

        ing_t = client.post(
            "/api/dots/radar/ingest",
            json={
                "title": "今日实时构建监控",
                "status": "running",
                "outcome": "正在运行单测",
                "source_kind": "local_agent",
                "source_label": "CLI",
                "day": t_day,
            },
        )
        assert ing_t.status_code == 201
        ing_t_id = ing_t.json()["item"]["item_id"]

        # 3. Also ensure a real Dae-Wings mission with a ProgressArtifact projects cleanly
        from daedalus.harness.contracts import ProgressArtifact

        rt = app.state.daedalus.dots
        real_mission = rt.create_mission(title="真实任务进度映射", objective="测试进度卡片映射")
        sess, _ = rt.missions.start_session(real_mission.mission_id)
        rt.missions.checkpoint_turn(
            sess.session_id,
            turn_count=1,
            tokens_delta=0,
            tainted=False,
            progress=ProgressArtifact(
                mission_id=real_mission.mission_id,
                session_id=sess.session_id,
                completed_items=("已核对接口字段",),
                pending_items=("补充回归测试",),
            ),
        )
        snap = client.get("/api/dots/radar").json()
        assert snap["summary"]["local_git"] >= 1
        assert snap["summary"]["local_agent"] == 2
        assert snap["summary"]["running"] >= 1
        assert snap["summary"]["dots_mission"] >= 1
        assert any(
            it["source_kind"] == "dots_mission" and "已核对接口字段" in it["summary"]
            for it in snap["items"]
        )

        # 4. Yesterday full daily report (defaults to day=yesterday, excludes today's items from main groups)
        rep = client.get("/api/dots/radar/daily-report", params={"day": "yesterday"}).json()["report"]
        assert rep["day"] == y_day
        assert rep["is_yesterday"] is True
        assert any("deliver yesterday summary pipeline" in x["title"] for x in rep["local_git"])
        assert any(x["item_id"] == ing_y_id for x in rep["local_agents"])
        assert not any(x["item_id"] == ing_t_id for x in rep["local_agents"])
        assert "昨日全域工作复盘" in rep["rendered_markdown"]
        assert "昨日接口性能分析" in rep["rendered_markdown"]

        # 5. Promote captured item into a real Dae-Wings mission & dismiss + toggle source
        prom = client.post(f"/api/dots/radar/items/{ing_y_id}/promote")
        assert prom.status_code == 200
        created_mid = prom.json()["mission"]["mission_id"]
        assert client.get(f"/api/dots/missions/{created_mid}").status_code == 200

        dis = client.post(f"/api/dots/radar/items/{ing_t_id}/dismiss", json={"dismissed": True})
        assert dis.status_code == 200 and dis.json()["item"]["dismissed"] is True

        tog = client.post(f"/api/dots/radar/sources/{src_id}/toggle", json={"enabled": False})
        assert tog.status_code == 200 and tog.json()["source"]["enabled"] is False

        assert client.delete(f"/api/dots/radar/sources/{src_id}").status_code == 200


def test_dots_js_floating_radar_orb_and_report_contracts() -> None:
    """Verify dots.js floating orb viewport clamping, anchor geometry, XSS safety & report rendering."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    js_body = f"""
const assert = require("assert");
global.WingsMD = require({json.dumps(str(STATIC_DIR / "wings-md.js"))});
const ui = require({json.dumps(str(STATIC_DIR / "dots.js"))});

// 1. Draggable orb clamps strictly inside viewport bounds
const p1 = ui.clampFloatingOrbPos(-120, 5000, 1280, 800, 120, 38);
assert.strictEqual(p1.x, 14);
assert.strictEqual(p1.y, 800 - 38 - 14);

const anchor = ui.computeRadarPanelAnchor({{ left: 1120, top: 680, right: 1240, bottom: 718 }}, 1280, 800, 410, 500);
assert(anchor.left >= 12 && anchor.left + 410 <= 1280);
assert(anchor.top >= 12 && anchor.top < 680, "panel should pop above orb near bottom");

// 2. Render radar items escapes XSS and shows deliverables + promote/dismiss
const itemsHtml = ui.renderRadarItems([
  {{
    item_id: "r1",
    source_kind: "local_git",
    source_label: "repo",
    status: "running",
    title: "feat<script>alert(1)</script>",
    summary: "修改 <b>2</b> 个文件",
    outcome: "2 个文件待提交",
    deliverables: ["app.py", "readme.md"],
  }},
]);
assert(itemsHtml.includes("进行中"));
assert(itemsHtml.includes("本地 Git"));
assert(itemsHtml.includes("app.py"));
assert(!itemsHtml.includes("<script>alert(1)</script>"));
assert(itemsHtml.includes('data-radar-promote="r1"'));
assert(itemsHtml.includes('data-radar-dismiss="r1"'));

// 3. Render daily report groups local_git, remote_git, local_agents, open_followups
const repSample = {{
  day: "2026-12-06",
  is_yesterday: true,
  summary: {{
    total_activities: 4,
    local_git_count: 1,
    remote_git_count: 1,
    local_agent_count: 1,
    dots_mission_count: 1,
    open_followups_count: 1,
  }},
  highlights: ["[repo] 昨日交付"],
  local_git: [{{ item_id: "g1", source_kind: "local_git", source_label: "repo", status: "completed", title: "昨日提交", outcome: "完成" }}],
  remote_git: [],
  local_agents: [{{ item_id: "a1", source_kind: "local_agent", source_label: "Codex", status: "completed", title: "跑通单测", outcome: "通过" }}],
  open_followups: [],
}};
const repHtml = ui.renderDailyRadarReport(repSample);
assert(repHtml.includes("昨日提交") && repHtml.includes("跑通单测"));
assert(repHtml.includes("本地 Git 改动与提交") && repHtml.includes("待跟进事项"));

// 4. Translucent bubble edge-snap, humanized schedule, brief visual hero SVG, and memory portrait bar
const snapLeft = ui.snapBubbleToEdge(180, 12, 1280, 800, 50);
assert.strictEqual(snapLeft.edge, "left");
assert.strictEqual(snapLeft.x, 0);
assert(snapLeft.y >= 64, "bubble y must stay clear of top header");

const snapRight = ui.snapBubbleToEdge(980, 9999, 1280, 800, 50);
assert.strictEqual(snapRight.edge, "right");
assert.strictEqual(snapRight.x, 1280 - 50);
assert.strictEqual(snapRight.y, 800 - 50 - 24);

assert.strictEqual(ui.humanizeSchedule("cron", "0 9 * * 1-5"), "每个工作日 09:00");
assert.strictEqual(ui.humanizeSchedule("interval", "1h"), "每小时巡检");

const heroHtml = ui.renderBriefVisualHero(repSample, {{ summary: {{ recent_drafts_count: 1, pending_decisions_count: 0 }} }});
assert(heroHtml.includes("<svg") && heroHtml.includes("wings-stack-bar") && heroHtml.includes("昨日共推进 5 项成果"));

const portraitHtml = ui.renderMemoryPortrait([
  {{ temperature_band: "hot", pinned: true }},
  {{ temperature_band: "warm", pinned: false }},
  {{ temperature_band: "cold", pinned: false }},
]);
assert(portraitHtml.includes("wings-portrait-bar") && portraitHtml.includes("共记住 3 条"));
"""
    proc = subprocess.run([node, "-e", js_body], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
