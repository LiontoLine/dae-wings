"""Cohesive share-inbox, activity radar, daily report, and work-brief orchestration helpers."""

from __future__ import annotations

import base64 as _b64
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from daedalus.domain.fsm import RunState
from daedalus.domain.ids import new_id, utc_now
from daedalus.harness.channels import NotificationMessage, NotificationSeverity
from daedalus.harness.contracts import OutboxStatus, WorkspaceKind
from daedalus.harness.evidence import (
    audit_draft_evidence,
    index_workspace_sources,
    read_utf8_exact,
    sanitize_source_filename,
    sha256_text,
)
from daedalus.harness.handoff import MissionAutoResumeBlockedError
from daedalus.harness.loop import LoopResult
from daedalus.harness.radar import RadarNotFoundError, _to_local_day_and_utc_iso, local_day_iso, resolve_report_day
from daedalus.harness.workspace_io import DotsMissionNotFound, DotsRuntimeError, ingest_sources, mission_workspace_dir
from daedalus.infrastructure.redact import redact_text

_RADAR_RANK = {"running": 0, "attention": 1, "pending_sync": 2, "completed": 3}

_SHARE_STATE_OUTCOMES = {
    "paused_user": ("paused", "attention", "任务已被人工暂停，等待恢复"),
    "failed": ("failed", "attention", "整理执行失败，待重试"),
    "paused_session": ("paused", "attention", "会话已暂停，等待人工恢复整理"),
    "awaiting_approval": ("awaiting_approval", "attention", "待人工签批后继续整理"),
    "needs_review": ("needs_review", "attention", "处理状态待确认"),
}


def _sort_radar_items(items: list[dict[str, Any]]) -> None:
    items.sort(
        key=lambda it: (
            _RADAR_RANK.get(str(it.get("status") or ""), 9),
            -datetime.fromisoformat(str(it.get("observed_at") or utc_now()).replace("Z", "+00:00")).timestamp(),
        )
    )


def _push_channel_summary(runtime: Any, *, title: str, headline: str) -> dict[str, Any]:
    receipts = runtime.channels.notify(
        NotificationMessage(
            severity=NotificationSeverity.INFO,
            title=title,
            summary=headline,
            action_url=f"{runtime.console_base_url}/wings" if runtime.console_base_url else "/wings",
        )
    )
    delivered = [r for r in receipts if r.ok and not r.skipped]
    failed = [r for r in receipts if not r.ok and not r.skipped]
    push_ok = len(delivered) > 0 and len(failed) == 0
    return {
        "push_ok": push_ok,
        "push_status": "sent" if push_ok else ("failed" if failed else "no_enabled_channel"),
        "push_receipts": [r.to_dict() for r in receipts],
    }


def build_work_brief(runtime: Any, *, day_iso: str = "") -> dict[str, Any]:
    """Produce a user-centric work brief (changes, decisions, drafts, evidence gaps) + diagnostics."""
    target_day = (day_iso.strip() or utc_now()[:10])[:10]
    missions = runtime.list_missions(limit=25)
    approvals = runtime.list_approvals(status=OutboxStatus.AWAITING_APPROVAL.value, limit=30)

    changed_sources: list[dict[str, Any]] = []
    recent_drafts: list[dict[str, Any]] = []
    pending_decisions: list[dict[str, Any]] = [
        {
            "kind": "approval",
            "mission_id": a["mission_id"],
            "outbox_id": a["outbox_id"],
            "title": f"待签批外部/敏感动作：{a['tool_name']}",
            "detail": f"风险级别 {a['risk_level']} · {'含外部内容隔离' if a['tainted_context'] else '本地发起'}",
            "created_at": a["created_at"],
        }
        for a in approvals
    ]
    evidence_gaps: list[dict[str, Any]] = []
    seen_source_keys: set[tuple[str, str]] = set()
    seen_draft_keys: set[tuple[str, str]] = set()
    ws_scan_cache: dict[str, tuple[list[dict[str, Any]], dict[str, tuple[str, list[str]]]]] = {}

    for m in missions:
        mid = str(m["mission_id"])
        m_title = str(m.get("title") or mid)
        try:
            ws_root = mission_workspace_dir(runtime, mid)
        except DotsMissionNotFound:
            continue
        if not ws_root.is_dir():
            continue

        ws_key = str(ws_root)
        if ws_key not in ws_scan_cache:
            indexed_all = index_workspace_sources(ws_root, include_drafts=True, max_files=90)["sources"]
            preindexed: dict[str, tuple[str, list[str]]] = {}
            for entry in indexed_all:
                entry_path = str(entry["path"])
                headings_lower = [str(h["text"]).strip().lower() for h in (entry.get("headings") or ())]
                meta = (str(entry["sha256"]), headings_lower)
                preindexed[entry_path] = meta
                if entry_path.startswith("sources/"):
                    preindexed.setdefault(Path(entry_path).name, meta)
            ws_scan_cache[ws_key] = (indexed_all, preindexed)
        indexed_all, preindexed_meta = ws_scan_cache[ws_key]

        non_draft_count = 0
        for src in indexed_all:
            if src["role"] == "draft":
                continue
            if non_draft_count >= 30:
                break
            non_draft_count += 1
            key = (ws_key, src["path"])
            if key not in seen_source_keys:
                seen_source_keys.add(key)
                changed_sources.append(
                    {
                        "mission_id": mid,
                        "mission_title": m_title,
                        "path": src["path"],
                        "name": src["name"],
                        "role": src["role"],
                        "short_hash": src["short_hash"],
                        "modified_at": src["modified_at"],
                        "open_tasks_count": src["open_tasks_count"],
                        "obsidian_uri": src["obsidian_uri"],
                        "changed_today": str(src["modified_at"]).startswith(target_day),
                    }
                )

        for item in indexed_all:
            if item["role"] != "draft":
                continue
            dkey = (ws_key, item["path"])
            if dkey in seen_draft_keys:
                continue
            seen_draft_keys.add(dkey)
            try:
                full_text = (ws_root / item["path"]).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            audit = audit_draft_evidence(ws_root, item["path"], full_text, preindexed_sources=preindexed_meta)
            recent_drafts.append(
                {
                    "mission_id": mid,
                    "mission_title": m_title,
                    "path": item["path"],
                    "name": item["name"],
                    "modified_at": item["modified_at"],
                    "changed_today": str(item["modified_at"]).startswith(target_day),
                    "short_hash": item["short_hash"],
                    "obsidian_uri": item["obsidian_uri"],
                    "citations_count": audit["citations_count"],
                    "cited_claims": audit["cited_claims"],
                    "uncited_claims_count": audit["uncited_claims_count"],
                    "coverage_ratio": audit["coverage_ratio"],
                    "evaluated": audit["evaluated"],
                    "version_verified_count": audit["version_verified_count"],
                    "heading_verified_count": audit["heading_verified_count"],
                    "human_verified": audit["human_verified"],
                    "conflicts_count": len(audit["conflicts"]),
                    "unresolved_count": len(audit["unresolved_items"]),
                    "broken_citations_count": len(audit["broken_citations"]),
                    "stale_citations_count": len(audit["stale_citations"]),
                    "missing_heading_citations_count": len(audit["missing_heading_citations"]),
                }
            )
            for conflict in audit["conflicts"]:
                pending_decisions.append(
                    {
                        "kind": "conflict",
                        "mission_id": mid,
                        "mission_title": m_title,
                        "draft_path": item["path"],
                        "title": f"草稿存在信息冲突：{item['name']}",
                        "detail": conflict["text"],
                        "line": conflict["line"],
                    }
                )
            gap_specs = (
                (
                    "uncited_claims",
                    "uncited_claim",
                    "text",
                    lambda _e: "缺少 [来源: ...] 出处标注（或引用已过期/小节未命中）",
                ),
                (
                    "stale_citations",
                    "stale_citation",
                    "raw",
                    lambda e: f"源文档已更新（引用 @{e['short_hash']} → 当前 @{e['current_hash']}）",
                ),
                (
                    "missing_heading_citations",
                    "missing_heading",
                    "raw",
                    lambda e: f"源文档中未找到引用小节「{e.get('heading', '')}」",
                ),
                ("broken_citations", "broken_citation", "raw", lambda e: f"引用的源文件不存在：{e['path']}"),
                ("unresolved_items", "unresolved_item", "text", lambda _e: "待确认或未明确负责人/日期"),
            )
            for key_name, kind, text_key, reason_fn in gap_specs:
                for entry in audit[key_name]:
                    evidence_gaps.append(
                        {
                            "kind": kind,
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "source_path": entry.get("path", ""),
                            "expected_hash": entry.get("short_hash", ""),
                            "current_hash": entry.get("current_hash", ""),
                            "heading": entry.get("heading", ""),
                            "line": entry["line"],
                            "text": entry[text_key],
                            "reason": reason_fn(entry),
                        }
                    )

        for sess in reversed(runtime.missions.list_sessions(mid)):
            prog = runtime.missions.load_progress(sess)
            if prog is not None:
                for blocker in prog.open_blockers:
                    if not blocker.startswith("awaiting_approval:"):
                        pending_decisions.append(
                            {
                                "kind": "blocker",
                                "mission_id": mid,
                                "mission_title": m_title,
                                "title": f"任务阻塞：{m_title}",
                                "detail": blocker,
                            }
                        )
                break

    changed_sources.sort(key=lambda r: r["modified_at"], reverse=True)
    recent_drafts.sort(key=lambda r: r["modified_at"], reverse=True)
    diagnostics = runtime.verifier.generate_daily_digest(day_iso=target_day, record_event=False).to_dict()

    md_lines = [
        f"# Dae-Wings 工作简报 · {target_day}",
        "",
        f"- 近期草稿：{len(recent_drafts)} 份",
        f"- 待决策/审批/冲突：{len(pending_decisions)} 项",
        f"- 证据缺口（缺出处/版本过期/小节失配/待确认）：{len(evidence_gaps)} 项",
        f"- 关联素材：{len(changed_sources)} 份",
        "",
        "> 注：机器核验仅覆盖「源文件版本一致」与「引用小节精确命中」，事实正确性仍需人工核对。",
    ]
    if recent_drafts:
        md_lines.extend(["", "## 近期草稿与出处核验"])
        for d in recent_drafts[:12]:
            cov = f"{round(float(d['coverage_ratio']) * 100)}%" if d.get("evaluated") and d.get("coverage_ratio") is not None else "未评估"
            extra = "".join(
                [
                    f" · 过期 {d['stale_citations_count']}" if d.get("stale_citations_count") else "",
                    f" · 小节未命中 {d['missing_heading_citations_count']}" if d.get("missing_heading_citations_count") else "",
                ]
            )
            md_lines.append(f"- `{d['path']}`（出处定位覆盖：{cov} · 有效 {d['cited_claims']} / 缺口 {d['uncited_claims_count']}{extra} · 待人核对）")
    if pending_decisions:
        md_lines.extend(["", "## 待决策与审批事项"])
        md_lines.extend(f"- {p['title']}：{p.get('detail', '')}" for p in pending_decisions[:12])
    if evidence_gaps:
        md_lines.extend(["", "## 证据缺口与版本漂移"])
        md_lines.extend(f"- `{g.get('draft_path', '')}` L{g.get('line', '?')} · {g['reason']}：{g.get('text', '')[:120]}" for g in evidence_gaps[:15])
    if changed_sources:
        md_lines.extend(["", "## 关联素材动态"])
        md_lines.extend(
            f"- [{'今日更新' if s.get('changed_today') else '历史素材'}] `{s['path']}` @{s['short_hash']}（待办 {s.get('open_tasks_count', 0)}）"
            for s in changed_sources[:12]
        )

    day_drafts_count = sum(1 for d in recent_drafts if d.get("changed_today"))
    return {
        "day": target_day,
        "summary": {
            "changed_sources_count": len(changed_sources),
            "recent_drafts_count": len(recent_drafts),
            "day_drafts_count": day_drafts_count,
            "pending_decisions_count": len(pending_decisions),
            "evidence_gaps_count": len(evidence_gaps),
        },
        "changed_sources": changed_sources[:20],
        "recent_drafts": recent_drafts[:20],
        "pending_decisions": pending_decisions[:20],
        "evidence_gaps": evidence_gaps[:30],
        "rendered_markdown": "\n".join(md_lines),
        "diagnostics": diagnostics,
    }


def push_work_brief(runtime: Any, *, day_iso: str = "") -> dict[str, Any]:
    brief = build_work_brief(runtime, day_iso=day_iso)
    s = brief["summary"]
    headline = (
        f"草稿 {s['recent_drafts_count']} 份 · 待决策 {s['pending_decisions_count']} 项 · "
        f"证据缺口 {s['evidence_gaps_count']} 项 · 素材 {s['changed_sources_count']} 份"
    )
    top_drafts = [d["name"] for d in brief["recent_drafts"][:3]]
    if top_drafts:
        headline += "｜近期草稿：" + "、".join(top_drafts)
    return {**brief, **_push_channel_summary(runtime, title=f"Dae-Wings 工作简报 · {brief['day']}", headline=headline)}


def live_mission_radar_items(runtime: Any, *, day_iso: str = "") -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for m in runtime.list_missions(limit=20):
        mid = str(m["mission_id"])
        updated = str(m.get("updated_at") or m.get("created_at") or "")
        local_day, utc_obs = _to_local_day_and_utc_iso(updated)
        if day_iso and local_day != day_iso:
            continue
        if int(m.get("session_count") or 0) == 0 and not m.get("running_in_background"):
            continue
        status_raw = str(m.get("status") or "PENDING")
        delivery_info = runtime._latest_delivery_for_mission(mid)
        running = bool(m.get("running_in_background")) or status_raw == "RUNNING"
        if status_raw == "AWAITING_APPROVAL":
            radar_status = "attention"
        elif running and (bool(m.get("running_in_background")) or int(m.get("session_count") or 0) > 0):
            radar_status = "running"
        elif status_raw in {"FAILED", "PAUSED", "CANCELLED", "WAITING_EVENT"}:
            radar_status = "attention"
        elif status_raw == "COMPLETED":
            d_grade = str((delivery_info or {}).get("grade") or "")
            radar_status = "attention" if d_grade in {"PARTIAL", "NEEDS_CONFIRMATION"} else "completed"
        else:
            radar_status = "attention"

        deliverables: list[str] = []
        try:
            ws_root = mission_workspace_dir(runtime, mid)
            if ws_root.is_dir():
                deliverables = [
                    Path(it["path"]).name
                    for it in index_workspace_sources(ws_root, include_drafts=True, max_files=30)["sources"]
                    if it.get("role") == "draft"
                ][:6]
        except DotsMissionNotFound:
            pass

        latest_summary = ""
        for sess in reversed(runtime.missions.list_sessions(mid)):
            prog = runtime.missions.load_progress(sess)
            if prog is not None:
                parts = [
                    *(f"已完成：{x}" for x in prog.completed_items[:2]),
                    *(f"待办：{x}" for x in prog.pending_items[:2]),
                ]
                if parts:
                    latest_summary = " · ".join(parts)[:160]
                    break

        outcome_map = {
            "AWAITING_APPROVAL": f"待签批 {int(m.get('pending_approvals') or 0)} 项",
            "PAUSED": "任务已暂停，可随时继续",
            "CANCELLED": "任务已取消",
            "WAITING_EVENT": "等待外部事件触发",
        }
        if radar_status == "attention":
            if status_raw in outcome_map:
                outcome = outcome_map[status_raw]
            elif status_raw == "COMPLETED" and delivery_info:
                outcome = f"{delivery_info.get('grade_label') or '待确认'} · 需核对产物"
            else:
                outcome = "任务失败待处理"
        elif radar_status == "running":
            outcome = "正在后台执行中"
        elif deliverables:
            outcome = f"{(delivery_info or {}).get('grade_label') or '已生成'} {len(deliverables)} 份草稿（{'、'.join(deliverables[:3])}）"
        else:
            outcome = f"{(delivery_info or {}).get('grade_label') or '已回复'} · 对话交付"

        results.append(
            {
                "item_id": f"mission:{mid}",
                "source_id": "dae_wings",
                "source_kind": "dots_mission",
                "source_label": "Dae-Wings 对话",
                "status": radar_status,
                "title": str(m.get("title") or m.get("objective") or mid)[:80],
                "summary": latest_summary or str(m.get("objective") or "")[:140],
                "outcome": outcome,
                "deliverables": deliverables,
                "ref_id": mid,
                "workspace_path": str(m.get("workspace_root") or ""),
                "day_iso": local_day,
                "observed_at": utc_obs,
                "dismissed": False,
                "promoted_mission_id": mid,
                "updated_at": updated,
            }
        )
    return results


def get_radar_snapshot(
    runtime: Any,
    *,
    scan: bool = False,
    include_remote: bool = False,
    day_iso: str = "",
    source_kind: str = "",
    status: str = "",
    include_dismissed: bool = False,
) -> dict[str, Any]:
    scan_result = runtime.radar.scan(include_remote=include_remote) if scan else None
    resolved_day = resolve_report_day(day_iso) if day_iso.strip() else ""
    all_captured = runtime.radar.list_items(day_iso=resolved_day, include_dismissed=False, limit=250)
    live_missions = runtime._live_mission_radar_items(day_iso=resolved_day)
    if source_kind == "dots_mission":
        captured = []
    elif include_dismissed:
        captured = runtime.radar.list_items(day_iso=resolved_day, source_kind=source_kind, status=status, include_dismissed=True, limit=120)
    else:
        captured = [
            it for it in all_captured if (not source_kind or it.get("source_kind") == source_kind) and (not status or it.get("status") == status)
        ][:120]
    mission_items = (
        []
        if source_kind and source_kind != "dots_mission"
        else ([it for it in live_missions if it.get("status") == status] if status else list(live_missions))
    )

    merged = [*captured, *mission_items]
    _sort_radar_items(merged)
    all_items = [*all_captured, *live_missions]
    sources = runtime.radar.list_sources()
    return {
        "summary": {
            "total": len(all_items),
            "running": sum(1 for it in all_items if it["status"] == "running"),
            "completed": sum(1 for it in all_items if it["status"] == "completed"),
            "pending_sync": sum(1 for it in all_items if it["status"] == "pending_sync"),
            "attention": sum(1 for it in all_items if it["status"] == "attention"),
            "local_git": sum(1 for it in all_items if it["source_kind"] == "local_git"),
            "remote_git": sum(1 for it in all_items if it["source_kind"] == "remote_git"),
            "local_agent": sum(1 for it in all_items if it["source_kind"] == "local_agent"),
            "dots_mission": sum(1 for it in all_items if it["source_kind"] == "dots_mission"),
            "sources_count": len(sources),
            "enabled_sources_count": sum(1 for s in sources if s["enabled"]),
        },
        "items": merged[:80],
        "sources": sources,
        "scan_result": scan_result,
        "yesterday_day": local_day_iso(-1),
        "today_day": local_day_iso(0),
    }


def promote_radar_item_to_mission(runtime: Any, item_id: str, *, actor: str = "user") -> dict[str, Any]:
    item = runtime.radar.get_item(item_id)
    if item is None:
        raise RadarNotFoundError(f"未找到雷达条目：{item_id!r}")
    if item.get("promoted_mission_id"):
        existing = runtime.missions.get_mission(item["promoted_mission_id"])
        if existing is not None:
            return {"item": item, "mission": existing.to_dict(), "already_promoted": True}

    ws_candidate = str(item.get("workspace_path") or "").strip()
    ws_root, ws_kind = "", WorkspaceKind.LOCAL_DIR
    if ws_candidate and Path(ws_candidate).is_dir() and item["source_kind"] in {"local_git", "remote_git"}:
        try:
            resolved = runtime._validate_mission_workspace_root(ws_candidate)
            if (resolved / ".git").exists():
                ws_root, ws_kind = str(resolved), WorkspaceKind.GIT_REPO
        except DotsRuntimeError:
            ws_root = ""

    deliv_txt = "、".join(item.get("deliverables") or [])
    objective_lines = [
        f"跟进来源（{item['source_label']} · {item['source_kind']}）：{item['title']}",
        *([f"摘要：{item['summary']}"] if item.get("summary") else []),
        *([f"当前结果：{item['outcome']}"] if item.get("outcome") else []),
        *([f"关联产物/文件：{deliv_txt}"] if deliv_txt else []),
        "请先梳理现状与未完成事项，给出清晰可执行的跟进建议或直接完成后续整理。",
    ]
    mission = runtime.create_mission(
        title=f"跟进：{item['title'][:58]}",
        objective="\n".join(objective_lines),
        workspace_root=ws_root,
        workspace_kind=ws_kind,
        actor=actor,
    )
    return {
        "item": runtime.radar.mark_promoted(item_id, mission.mission_id),
        "mission": mission.to_dict(),
        "already_promoted": False,
    }


def build_daily_report(
    runtime: Any, *, day_iso: str = "yesterday", scan: bool = False, include_remote: bool = False, push: bool = False
) -> dict[str, Any]:
    target_day = resolve_report_day(day_iso)
    is_yesterday = target_day == local_day_iso(-1)
    if scan:
        runtime.radar.scan(include_remote=include_remote)
    work_brief = build_work_brief(runtime, day_iso=target_day)
    day_items = runtime.radar.list_items(day_iso=target_day, include_dismissed=False, limit=120)
    mission_items = runtime._live_mission_radar_items(day_iso=target_day)

    local_git = [it for it in day_items if it["source_kind"] == "local_git"]
    remote_git = [it for it in day_items if it["source_kind"] == "remote_git"]
    local_agents = [it for it in day_items if it["source_kind"] == "local_agent"]
    active_alerts = [
        it for it in runtime.radar.list_items(include_dismissed=False, limit=60) if it["status"] in {"running", "attention", "pending_sync"}
    ]

    open_followups: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for it in [*day_items, *mission_items, *active_alerts]:
        if it["status"] in {"running", "attention", "pending_sync"} and it["item_id"] not in seen_ids:
            seen_ids.add(it["item_id"])
            open_followups.append(
                {
                    "kind": "radar_item",
                    "item_id": it["item_id"],
                    "source_kind": it["source_kind"],
                    "status": it["status"],
                    "title": it["title"],
                    "detail": it["outcome"] or it["summary"],
                    "workspace_path": it.get("workspace_path", ""),
                }
            )
    for pd in work_brief.get("pending_decisions") or []:
        open_followups.append(
            {
                "kind": pd.get("kind", "decision"),
                "mission_id": pd.get("mission_id", ""),
                "draft_path": pd.get("draft_path", ""),
                "created_at": pd.get("created_at", ""),
                "title": pd.get("title", ""),
                "detail": pd.get("detail", ""),
            }
        )

    highlights = [
        f"[{it['source_label']}] {it['title']}" + (f" — {it['outcome'] or it['summary']}" if (it["outcome"] or it["summary"]) else "")
        for it in [*local_git, *remote_git, *local_agents, *mission_items][:8]
    ]
    title_prefix = "昨日全域工作复盘" if is_yesterday else "全域工作复盘"
    day_drafts_count = int(work_brief["summary"].get("day_drafts_count", work_brief["summary"]["recent_drafts_count"]))
    day_item_ids = {it["item_id"] for it in [*day_items, *mission_items]}
    day_draft_paths = {d["path"] for d in work_brief.get("recent_drafts") or [] if d.get("changed_today")}
    day_open_followups_count = sum(
        1
        for f in open_followups
        if (f.get("kind") == "radar_item" and f.get("item_id") in day_item_ids)
        or (f.get("kind") == "conflict" and f.get("draft_path", "") in day_draft_paths)
        or (f.get("kind") == "approval" and str(f.get("created_at") or "").startswith(target_day))
    )
    total_activities = len(local_git) + len(remote_git) + len(local_agents) + len(mission_items)
    has_today_activities = False
    if is_yesterday and total_activities == 0 and day_drafts_count == 0:
        today_iso = local_day_iso(0)
        has_today_activities = bool(
            any(str(d.get("modified_at") or "").startswith(today_iso) for d in (work_brief.get("recent_drafts") or []))
            or runtime._live_mission_radar_items(day_iso=today_iso)
            or runtime.radar.list_items(day_iso=today_iso, include_dismissed=False, limit=1)
        )
    summary = {
        "day": target_day,
        "is_yesterday": is_yesterday,
        "local_git_count": len(local_git),
        "remote_git_count": len(remote_git),
        "local_agent_count": len(local_agents),
        "dots_mission_count": len(mission_items),
        "recent_drafts_count": work_brief["summary"]["recent_drafts_count"],
        "day_drafts_count": day_drafts_count,
        "open_followups_count": len(open_followups),
        "day_open_followups_count": day_open_followups_count,
        "total_activities": total_activities,
        "has_today_activities": has_today_activities,
    }

    md_lines = [
        f"# Dae-Wings {title_prefix} · {target_day}",
        "",
        f"- 本地 Git 改动/提交：{len(local_git)} 项",
        f"- 线上 Git 动态：{len(remote_git)} 项",
        f"- 本机 Agent 任务摘要：{len(local_agents)} 项",
        f"- Dae-Wings 对话协作：{len(mission_items)} 项（草稿 {summary['recent_drafts_count']} 份）",
        f"- 待跟进事项：{len(open_followups)} 项",
    ]
    for heading, grp in (
        ("本地 Git 改动与提交", local_git),
        ("线上 Git 动态", remote_git),
        ("本机 Agent 任务成果", local_agents),
        ("Dae-Wings 对话推进", mission_items),
    ):
        if grp:
            md_lines.extend(["", f"## {heading}"])
            for it in grp[:15]:
                delivs = "、".join(it.get("deliverables") or [])
                detail = it.get("outcome") or it.get("summary")
                md_lines.append(
                    f"- **{it['title']}**（{it['source_label']}）" + (f"：{detail}" if detail else "") + (f" 〔文件: {delivs}〕" if delivs else "")
                )
    if open_followups:
        md_lines.extend(["", "## 待跟进与待确认"])
        md_lines.extend(f"- {f['title']}：{f.get('detail', '')}" for f in open_followups[:15])
    md_lines.extend(["", "---", "", work_brief.get("rendered_markdown", "")])

    report: dict[str, Any] = {
        "day": target_day,
        "is_yesterday": is_yesterday,
        "summary": summary,
        "highlights": highlights,
        "local_git": local_git[:25],
        "remote_git": remote_git[:25],
        "local_agents": local_agents[:25],
        "dots_missions": mission_items[:20],
        "open_followups": open_followups[:25],
        "work_brief": work_brief,
        "rendered_markdown": "\n".join(md_lines),
    }
    if push:
        headline = f"Git 本地 {len(local_git)} / 线上 {len(remote_git)} · 本机 Agent {len(local_agents)} · 待跟进 {len(open_followups)}"
        report.update(_push_channel_summary(runtime, title=f"Dae-Wings {title_prefix} · {target_day}", headline=headline))
    return report


def _mark_batch(runtime: Any, batch_ids: tuple[str, ...], state_key: str) -> str:
    share_st, radar_st, radar_out = _SHARE_STATE_OUTCOMES[state_key]
    if batch_ids:
        runtime.shares.mark_status(batch_ids, share_st)
        for sid in batch_ids:
            runtime.radar.update_item_status_by_ref(sid, status=radar_st, outcome=radar_out)
    return share_st


def finalize_share_batch(
    runtime: Any,
    share_batch_ids: tuple[str, ...],
    *,
    resumed_paused_ids: tuple[str, ...] = (),
    result: LoopResult | None,
    error: Exception | None = None,
) -> str:
    """Bind each `ShareItem` & radar entry to real execution status + content-version read evidence."""
    if not share_batch_ids and not resumed_paused_ids:
        return ""
    all_target_ids = tuple(dict.fromkeys([*share_batch_ids, *resumed_paused_ids]))
    # Guard against concurrent cancel_mission() race: never resurrect shares on a CANCELLED mission.
    target_mission_id = str(getattr(result, "mission_id", "") or "").strip()
    if not target_mission_id:
        sample_items = runtime.shares.get_shares_by_ids(all_target_ids[:1])
        if sample_items:
            target_mission_id = str(sample_items[0].mission_id or "").strip()
    if target_mission_id:
        live_mission = runtime.missions.get_mission(target_mission_id)
        if live_mission is not None and live_mission.status is RunState.CANCELLED:
            runtime.shares.mark_status(all_target_ids, "failed")
            for sid in all_target_ids:
                runtime.radar.update_item_status_by_ref(sid, status="attention", outcome="所属任务已取消")
            return "failed"
    if isinstance(error, MissionAutoResumeBlockedError):
        return _mark_batch(runtime, share_batch_ids, "paused_user")
    if error is not None or result is None or result.status in {RunState.FAILED, RunState.CANCELLED}:
        fail_ids = all_target_ids if (result is not None and result.status is RunState.CANCELLED) else share_batch_ids
        return _mark_batch(runtime, fail_ids, "failed")
    if result.status in {RunState.PAUSED, RunState.WAITING_EVENT}:
        return _mark_batch(runtime, share_batch_ids, "paused_session")
    if result.status is RunState.AWAITING_APPROVAL:
        return _mark_batch(runtime, all_target_ids, "awaiting_approval")
    if result.status is not RunState.COMPLETED:
        return _mark_batch(runtime, share_batch_ids, "needs_review") if share_batch_ids else ""

    observed_reads: list[tuple[str, str, str]] = []
    for trace in result.traces:
        call_paths = {
            str(tc.get("call_id") or "").strip(): str(tc.get("path") or "").strip() for tc in trace.tool_calls if str(tc.get("call_id") or "").strip()
        }
        for idx, tres in enumerate(trace.tool_results):
            if not bool(tres.get("ok")) or str(tres.get("tool_name") or "").strip() not in {"fs_read", "source_read"}:
                continue
            cid = str(tres.get("call_id") or "").strip()
            raw_path = str(tres.get("path") or "").strip() or call_paths.get(cid, "")
            if (
                not raw_path
                and not cid
                and idx < len(trace.tool_calls)
                and str(trace.tool_calls[idx].get("tool_name") or "").strip() == str(tres.get("tool_name") or "").strip()
            ):
                raw_path = str(trace.tool_calls[idx].get("path") or "").strip()
            norm = raw_path.replace("\\", "/").strip().lstrip("./").lstrip("/")
            if not norm:
                continue
            obs_sha = str(tres.get("blob_sha256") or "").strip()
            if not obs_sha and not bool(tres.get("truncated")) and tres.get("output"):
                obs_sha = sha256_text(str(tres["output"]))
            observed_reads.append((norm, obs_sha, ""))

    # Merge verified prior-session read observations from persisted mission timeline so Pause->Resume
    # or Approval->Resume does not lose Session 1's version-bound & post-receive read evidence.
    if target_mission_id and hasattr(runtime, "events"):
        prior_call_paths: dict[str, str] = {}
        for evt in runtime.events.events_after(target_mission_id, 0):
            p = evt.payload if isinstance(evt.payload, dict) else {}
            if evt.event_type == "tool_called" and str(p.get("tool_name") or "") in {"fs_read", "source_read"}:
                cid = str(p.get("call_id") or "").strip()
                preview = str(p.get("arguments_preview") or "")
                if cid and preview:
                    try:
                        parsed_prev = json.loads(preview)
                        if isinstance(parsed_prev, dict) and parsed_prev.get("path"):
                            prior_call_paths[cid] = str(parsed_prev["path"]).strip()
                    except ValueError:
                        pass
            elif evt.event_type == "tool_result" and bool(p.get("ok")) and str(p.get("tool_name") or "") in {"fs_read", "source_read"}:
                cid = str(p.get("call_id") or "").strip()
                raw_path = str(p.get("path") or "").strip() or prior_call_paths.get(cid, "")
                norm = raw_path.replace("\\", "/").strip().lstrip("./").lstrip("/")
                obs_sha = str(p.get("blob_sha256") or "").strip()
                evt_ts = str(getattr(evt, "created_at", "") or "").strip()
                if norm and obs_sha:
                    observed_reads.append((norm, obs_sha, evt_ts))

    def _read_with_version(it: Any) -> bool:
        rel_norm = str(it.rel_path or "").replace("\\", "/").strip().lstrip("./").lstrip("/")
        if not rel_norm:
            return False
        fname = Path(rel_norm).name
        expected_sha = str(getattr(it, "blob_sha256", "") or "").strip()
        received_at = str(getattr(it, "received_at", "") or "").strip()
        for norm, obs_sha, evt_ts in observed_reads:
            if evt_ts and received_at and evt_ts < received_at:
                continue
            path_ok = norm == rel_norm or (
                bool(fname) and norm == f"sources/{fname}" and (rel_norm == f"sources/{fname}" or rel_norm.endswith(f"/{fname}"))
            )
            if not path_ok:
                continue
            if expected_sha:
                if obs_sha and obs_sha == expected_sha:
                    return True
            elif not evt_ts or (received_at and evt_ts >= received_at):
                return True
        return False

    items = runtime.shares.get_shares_by_ids(share_batch_ids) if share_batch_ids else []
    all_read = bool(items)
    for it in items:
        ok_read = _read_with_version(it)
        if ok_read:
            runtime.shares.mark_status((it.share_id,), "processed")
            runtime.radar.update_item_status_by_ref(it.share_id, status="completed", outcome="已读取对应版本原文并提炼重点")
        else:
            all_read = False
            runtime.shares.mark_status((it.share_id,), "needs_review")
            runtime.radar.update_item_status_by_ref(it.share_id, status="attention", outcome="未读取该版本分享原文，请人工核对")
    for p_it in runtime.shares.get_shares_by_ids(resumed_paused_ids) if resumed_paused_ids else ():
        if p_it.processing_status == "paused" and _read_with_version(p_it):
            runtime.shares.mark_status((p_it.share_id,), "processed")
            runtime.radar.update_item_status_by_ref(p_it.share_id, status="completed", outcome="人工恢复并读取原文完成整理")
    return ("processed" if all_read else "needs_review") if items else "resumed"


def drain_share_inbox_queue(runtime: Any, mission_id: str, *, actor: str = "mobile") -> dict[str, Any]:
    with runtime._share_drain_lock:
        with runtime._lock:
            if runtime._closed:
                return {"dispatched": False, "reason": "runtime_closed", "batch_ids": []}
        if runtime.is_mission_busy(mission_id):
            return {"dispatched": False, "reason": "mission_busy", "batch_ids": []}
        mission = runtime.missions.get_mission(mission_id)
        if mission is None or mission.status in {
            RunState.RUNNING,
            RunState.AWAITING_APPROVAL,
            RunState.WAITING_EVENT,
            RunState.CANCELLED,
            RunState.PARTIAL_FAILURE,
        }:
            reason_suffix = "missing" if mission is None else mission.status.value.lower()
            return {"dispatched": False, "reason": f"mission_{reason_suffix}", "batch_ids": []}
        pause_reason = runtime.missions.pause_block_reason(mission_id)
        if pause_reason:
            return {"dispatched": False, "reason": pause_reason, "batch_ids": []}
        batch = runtime.shares.claim_queued(mission_id, limit=12)
        if not batch:
            return {"dispatched": False, "reason": "queue_empty", "batch_ids": []}
        batch_ids = tuple(item.share_id for item in batch)
        if len(batch) == 1:
            only = batch[0]
            prompt = (
                f"我刚从手机（{only.source_app}）分享了一份内容，已存入只读素材 `{Path(only.rel_path).name or only.share_id}`。"
                "请帮我快速提炼核心重点、行动建议或待确认事项（标注出处）。"
            )
        else:
            listing = "\n".join(f"- [{it.source_app}] `{Path(it.rel_path).name}`（{it.title or it.topic or it.share_id}）" for it in batch)
            prompt = (
                f"我连续从手机分享了 {len(batch)} 份新素材，已全部存入只读 `sources/` 目录：\n"
                f"{listing}\n请按主题合并梳理核心重点、行动清单或待确认事项（每条标注对应出处）。"
            )
        try:
            runtime.run_chat(mission_id, message=prompt, wait=False, actor=actor, share_batch_ids=batch_ids)
            return {"dispatched": True, "reason": "dispatched", "batch_ids": list(batch_ids)}
        except (DotsRuntimeError, RuntimeError):
            runtime.shares.mark_status(batch_ids, "queued")
            return {"dispatched": False, "reason": "queued_while_busy", "batch_ids": list(batch_ids)}


def handle_mobile_share(
    runtime: Any,
    *,
    title: str = "",
    text: str = "",
    url: str = "",
    filename: str = "",
    content_base64: str = "",
    source_app: str = "Android",
    auto_chat: bool = True,
    mission_id: str = "",
    actor: str = "mobile",
    client_share_id: str = "",
) -> dict[str, Any]:
    decoded_body = ""
    if content_base64.strip():
        try:
            decoded_body = _b64.b64decode(content_base64.strip(), validate=True)[:524_288].decode("utf-8", errors="replace")
        except (ValueError, UnicodeDecodeError) as error:
            raise DotsRuntimeError(f"分享文件内容解码失败：{error}") from error

    clean_title = runtime.connectors.scrub_text(title.strip())[:120]
    clean_url = runtime.connectors.scrub_text(url.strip())[:500]
    clean_text = runtime.connectors.scrub_text(text.strip())
    clean_app = runtime.connectors.scrub_text(source_app.strip() or "Android")[:60]
    parts = [
        *([f"# {clean_title}\n"] if clean_title else []),
        f"- 来源设备/应用：{clean_app}",
        *([f"- 来源链接：{clean_url}"] if clean_url else []),
        "",
        *([clean_text] if clean_text else []),
        *(["\n" + decoded_body] if decoded_body else []),
    ]
    doc_content = "\n".join(parts).strip()
    if not doc_content:
        raise DotsRuntimeError("分享内容不能为空")

    target_mid = mission_id.strip()
    if not target_mid:
        existing = [
            m
            for m in runtime.list_missions(limit=30)
            if m.get("title") == "📱 手机分享收件箱"
            and str(m.get("status") or "") not in {RunState.CANCELLED.value, RunState.PARTIAL_FAILURE.value}
        ]
        target_mid = (
            str(existing[0]["mission_id"])
            if existing
            else runtime.create_mission(
                title="📱 手机分享收件箱",
                objective="接收并整理从手机各 App 分享过来的网页、文本与文件，提炼重点与待办事项。",
                actor=actor,
            ).mission_id
        )

    content_hash = sha256_text(doc_content)
    dup = runtime.shares.find_duplicate(content_hash, client_share_id=client_share_id, mission_id=target_mid)
    if dup is not None:
        if auto_chat and dup.processing_status == "saved":
            upgraded = runtime.shares.upgrade_saved_to_queued(dup.share_id) or dup
            dispatched = bool(drain_share_inbox_queue(runtime, upgraded.mission_id, actor=actor).get("dispatched"))
            live_dup = runtime.shares.get_shares_by_ids([upgraded.share_id])[0]
            msg = "已在收件箱找到相同内容，已加入整理" if dispatched else "已收下，稍后一起整理"
            return {
                "saved": True,
                "deduplicated": True,
                "share_id": live_dup.share_id,
                "mission_id": live_dup.mission_id,
                "mission_url": f"/wings?mission={live_dup.mission_id}",
                "saved_file": {"path": live_dup.rel_path},
                "processing_status": live_dup.processing_status,
                "dispatched": dispatched,
                "message": msg,
                "share": live_dup.to_dict(),
            }
        return {
            "saved": True,
            "deduplicated": True,
            "share_id": dup.share_id,
            "mission_id": dup.mission_id,
            "mission_url": f"/wings?mission={dup.mission_id}",
            "saved_file": {"path": dup.rel_path},
            "processing_status": dup.processing_status,
            "dispatched": False,
            "message": "已收下过相同内容，无需重复发送",
            "share": dup.to_dict(),
        }

    app_slug = "".join(ch for ch in (source_app or "android").lower() if ch.isalnum() or ch in "-_")[:14] or "android"
    raw_name = filename.strip() or f"share-{app_slug}-{new_id('f')[-6:]}.md"
    if not Path(raw_name).suffix:
        raw_name += ".md"
    orig_safe_name = sanitize_source_filename(raw_name)
    blob_sha = runtime.blob_store.put_text(redact_text(doc_content), redact_secrets=False).sha256
    target_name = orig_safe_name
    existing_source = mission_workspace_dir(runtime, target_mid) / "sources" / orig_safe_name
    if existing_source.is_file() and not existing_source.is_symlink():
        try:
            if sha256_text(redact_text(read_utf8_exact(existing_source))) != blob_sha:
                target_name = sanitize_source_filename(f"{Path(orig_safe_name).stem[:96]}__{blob_sha[:8]}{Path(orig_safe_name).suffix or '.md'}")
        except Exception:  # noqa: BLE001
            pass
    ing_list = ingest_sources(runtime, target_mid, [{"name": target_name, "content": doc_content}], actor=actor).get("sources") or []
    saved_file = ing_list[0] if ing_list else {"path": f"sources/{target_name}"}
    saved_rel = str(saved_file.get("path") or f"sources/{target_name}")
    saved_name = Path(saved_rel).name

    share_item, created = runtime.shares.record_share(
        source_app=clean_app,
        title=clean_title or (clean_text.splitlines()[0][:60] if clean_text else orig_safe_name),
        url=clean_url,
        text_preview=(clean_text or decoded_body or clean_url)[:600],
        content_hash=content_hash,
        client_share_id=client_share_id,
        rel_path=saved_rel,
        mission_id=target_mid,
        processing_status="queued" if auto_chat else "saved",
        original_filename=orig_safe_name,
        blob_sha256=blob_sha,
    )
    if not created:
        return {
            "saved": True,
            "deduplicated": True,
            "share_id": share_item.share_id,
            "mission_id": share_item.mission_id,
            "mission_url": f"/wings?mission={share_item.mission_id}",
            "saved_file": {"path": share_item.rel_path},
            "processing_status": share_item.processing_status,
            "dispatched": False,
            "message": "已收下过相同内容，无需重复发送",
            "share": share_item.to_dict(),
        }

    headline = clean_title or (clean_text.splitlines()[0][:60] if clean_text else saved_name)
    radar_item = runtime.radar.ingest_item(
        title=f"[手机分享] {headline}"[:120],
        summary=clean_text[:160] or clean_url[:160] or f"来自 {source_app}",
        status="running" if auto_chat else "completed",
        outcome=f"已存入只读素材 sources/{saved_name}",
        deliverables=[saved_name],
        source_kind="local_agent",
        source_label=f"📱 {source_app[:24]}",
        ref_id=share_item.share_id,
        day_iso=local_day_iso(0),
    )
    dispatched = bool(drain_share_inbox_queue(runtime, target_mid, actor=actor).get("dispatched")) if auto_chat else False
    msg = ("已收下并开始整理" if dispatched else "已收下，稍后一起整理") if auto_chat else "已收下只读素材"
    live_share = runtime.shares.find_duplicate(content_hash, client_share_id=client_share_id, mission_id=target_mid) or share_item
    return {
        "saved": True,
        "deduplicated": False,
        "share_id": live_share.share_id,
        "mission_id": target_mid,
        "mission_url": f"/wings?mission={target_mid}",
        "saved_file": saved_file,
        "radar_item": radar_item,
        "processing_status": live_share.processing_status,
        "dispatched": dispatched,
        "message": msg,
        "share": live_share.to_dict(),
    }


def get_mobile_status(runtime: Any) -> dict[str, Any]:
    all_items = [*runtime.radar.list_items(include_dismissed=False, limit=250), *runtime._live_mission_radar_items()]
    _sort_radar_items(all_items)
    pending_approvals = len(runtime.list_approvals(status=OutboxStatus.AWAITING_APPROVAL.value, limit=30))
    pending_actions = runtime.mobile.list_actions(status="AWAITING_APPROVAL", limit=20)
    approved_actions = runtime.mobile.list_actions(status="APPROVED", limit=20)
    reconcile_actions = runtime.mobile.list_actions(status="RECONCILE_REQUIRED", limit=20)
    queued_shares_count = runtime.shares.count_by_status("queued")
    pending_commitments_count = len(runtime.proactive.list_commitments(status="pending", limit=200))
    running_n = sum(1 for it in all_items if it.get("status") == "running")
    attn_n = (
        sum(1 for it in all_items if it.get("status") in {"attention", "pending_sync"})
        + pending_approvals
        + len(pending_actions)
        + len(reconcile_actions)
        + pending_commitments_count
    )
    headline = (
        f"正在推进 {running_n} 项任务"
        if running_n > 0
        else (f"有 {attn_n} 项动态与待办等你留意" if attn_n > 0 else f"共记录 {len(all_items)} 项成果")
    )
    return {
        "running_count": running_n,
        "attention_count": attn_n,
        "total_count": len(all_items),
        "pending_approvals": pending_approvals,
        "pending_actions_count": len(pending_actions),
        "approved_actions_count": len(approved_actions),
        "reconcile_actions_count": len(reconcile_actions),
        "queued_shares_count": queued_shares_count,
        "pending_commitments_count": pending_commitments_count,
        "headline": headline,
        "top_items": all_items[:8],
        "yesterday_day": local_day_iso(-1),
        "today_day": local_day_iso(0),
    }
