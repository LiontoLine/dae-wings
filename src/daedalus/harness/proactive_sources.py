# ruff: noqa: RUF001
"""Proactive data-source harvester for Dae-Wings scheduled task plans.

Reuses existing Dae-Wings engines (`ActivityRadar`, `build_work_brief`, `list_approvals`,
`list_missions`, `MobileBridge`, read-only `git log`, and `index_workspace_sources`) to collect
real, time-scoped facts BEFORE invoking the model, and materializes a read-only source snapshot
under the trigger mission's `sources/` directory so `evidence.audit_draft_evidence()` can
deterministically verify every citation in the generated brief or weekly report.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from daedalus.harness.evidence import index_workspace_sources, sha256_text, short_hash
from daedalus.harness.triggers import TriggerPlan


@dataclass(frozen=True, slots=True)
class ProactiveEvidencePack:
    """Real harvested business facts, anomalies, and verifiable source handle for a scheduled run."""

    template_id: str
    local_date: str
    checked_sources: tuple[str, ...] = ()
    missing_sources: tuple[str, ...] = ()
    detected_anomalies: tuple[str, ...] = ()
    fact_count: int = 0
    snapshot_rel_path: str = ""
    snapshot_short_hash: str = ""
    rendered_context: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "local_date": self.local_date,
            "checked_sources": list(self.checked_sources),
            "missing_sources": list(self.missing_sources),
            "detected_anomalies": list(self.detected_anomalies),
            "fact_count": self.fact_count,
            "snapshot_rel_path": self.snapshot_rel_path,
            "snapshot_short_hash": self.snapshot_short_hash,
        }


def _run_readonly_git_log(repo_dir: Path, *, since_days: int = 7, limit: int = 25) -> list[str]:
    """Read recent commit summaries from a local git repository without mutating it."""
    if not (repo_dir / ".git").exists():
        return []
    since_arg = f"--since={max(1, int(since_days))}.days.ago"
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "log",
                since_arg,
                f"--max-count={max(1, min(50, int(limit)))}",
                "--date=short",
                "--pretty=format:%h | %ad | %an | %s",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except (OSError, subprocess.SubprocessError):
        return []


def _parse_local_date(local_date: str) -> datetime:
    try:
        return datetime.strptime(local_date[:10], "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        return datetime.now(UTC)


def harvest_proactive_evidence(
    runtime: Any,
    *,
    mission_id: str,
    plan: TriggerPlan | None,
    local_date: str,
) -> ProactiveEvidencePack:
    """Resolve a trigger plan's `data_sources` into real, verifiable business facts."""
    tpl_id = plan.template_id if plan is not None else "custom"
    requested = list(plan.data_sources) if plan is not None and plan.data_sources else []
    if not requested:
        return ProactiveEvidencePack(template_id=tpl_id, local_date=local_date)

    checked: list[str] = []
    missing: list[str] = []
    anomalies: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    fact_count = 0

    anchor_dt = _parse_local_date(local_date)
    yesterday_iso = (anchor_dt - timedelta(days=1)).strftime("%Y-%m-%d")
    week_days = {(anchor_dt - timedelta(days=d)).strftime("%Y-%m-%d") for d in range(7)}

    # Lazy shared work-brief cache so multiple workspace:* specs share ONE scan.
    brief_cache: dict[str, Any] | None = None

    def _get_brief() -> dict[str, Any]:
        nonlocal brief_cache
        if brief_cache is None:
            try:
                brief_cache = runtime.build_work_brief(day_iso=local_date)
            except Exception:  # noqa: BLE001
                brief_cache = {}
        return brief_cache

    # 1. Git commits (`git:week`, `git:today`)
    git_specs = [s for s in requested if s.startswith("git:")]
    if git_specs:
        since_days = 1 if all(s == "git:today" for s in git_specs) else 7
        candidate_repos: list[tuple[str, Path]] = []
        seen_paths: set[str] = set()
        try:
            for src in runtime.radar.list_sources():
                if src.get("kind") == "git_repo" and src.get("enabled", True) and src.get("path"):
                    p = Path(str(src["path"])).expanduser().resolve()
                    if str(p) not in seen_paths and (p / ".git").exists():
                        seen_paths.add(str(p))
                        candidate_repos.append((str(src.get("label") or p.name), p))
        except Exception:  # noqa: BLE001
            pass
        # Also inspect the mission workspace and runtime workspace root if they are git repos
        for cand_ws in (
            getattr(runtime, "workspace_root", None),
        ):
            if cand_ws is not None:
                p_ws = Path(cand_ws).expanduser().resolve()
                if str(p_ws) not in seen_paths and (p_ws / ".git").exists():
                    seen_paths.add(str(p_ws))
                    candidate_repos.append((p_ws.name, p_ws))
        try:
            m_ws = runtime._mission_workspace_dir(mission_id)
            if str(m_ws) not in seen_paths and (m_ws / ".git").exists():
                seen_paths.add(str(m_ws))
                candidate_repos.append((m_ws.name, m_ws))
        except Exception:  # noqa: BLE001
            pass

        git_lines: list[str] = []
        for label, repo_path in candidate_repos[:6]:
            commits = _run_readonly_git_log(repo_path, since_days=since_days, limit=20)
            for c in commits:
                git_lines.append(f"- [{label}] {c}")
        for spec in git_specs:
            checked.append(spec)
        if git_lines:
            fact_count += len(git_lines)
            sections.append(("Git 提交记录", git_lines[:30]))
        else:
            missing.append("git:近期无可用 Git 提交或尚未配置仓库")

    # 2. Activity Radar (`radar:yesterday`, `radar:today`, `radar:week`)
    radar_specs = [s for s in requested if s.startswith("radar:")]
    if radar_specs:
        radar_lines: list[str] = []
        try:
            snap = runtime.get_radar_snapshot(scan=False)
            items = list(snap.get("items") or [])
        except Exception:  # noqa: BLE001
            items = []
        want_days: set[str] = set()
        for spec in radar_specs:
            checked.append(spec)
            if spec == "radar:yesterday":
                want_days.add(yesterday_iso)
            elif spec == "radar:today":
                want_days.add(local_date)
            else:
                want_days.update(week_days)
        for it in items:
            if str(it.get("item_id") or "") == f"mission:{mission_id}":
                continue
            item_day = str(it.get("day_iso") or "")[:10]
            if want_days and item_day and item_day not in want_days:
                continue
            st = str(it.get("status") or "")
            title = str(it.get("title") or "").strip()
            outcome = str(it.get("outcome") or it.get("summary") or "").strip()
            src_lbl = str(it.get("source_label") or it.get("source_kind") or "radar")
            radar_lines.append(f"- [{item_day or local_date} · {src_lbl} · {st}] {title}：{outcome[:140]}")
            if st == "attention":
                anomalies.append(f"雷达异常项：{title}（{outcome[:100]}）")
        if radar_lines:
            fact_count += len(radar_lines)
            sections.append(("活动雷达摘要", radar_lines[:30]))
        else:
            missing.append(f"{','.join(radar_specs)}:时间范围内无活动雷达记录")

    # 3. Workspace sources & drafts (`workspace:sources/`, `workspace:drafts/`)
    ws_specs = [s for s in requested if s.startswith("workspace:")]
    if ws_specs:
        brief = _get_brief()
        ws_lines: list[str] = []
        for spec in ws_specs:
            checked.append(spec)
        if any("sources" in s for s in ws_specs):
            for s in (brief.get("changed_sources") or [])[:15]:
                ws_lines.append(
                    f"- [素材 · {s.get('mission_title', '')}] `{s.get('path', '')}` @{s.get('short_hash', '')}"
                    + (f"（待办 {s.get('open_tasks_count', 0)} 项）" if s.get("open_tasks_count") else "")
                )
            # Also include files placed directly inside the scheduled mission's own sources/
            # and the runtime workspace root's sources/ (with compact excerpts & open todos).
            seen_src_files: set[str] = set()
            source_roots: list[tuple[str, Path]] = []
            try:
                m_ws = runtime._mission_workspace_dir(mission_id)
                if m_ws.is_dir():
                    source_roots.append(("本任务素材", m_ws))
            except Exception:  # noqa: BLE001
                pass
            rt_ws = getattr(runtime, "workspace_root", None)
            if rt_ws is not None and Path(rt_ws).is_dir():
                source_roots.append(("工作区素材", Path(rt_ws)))
            for lbl, base_dir in source_roots:
                try:
                    own_idx = index_workspace_sources(base_dir, include_drafts=False, max_files=20)
                except Exception:  # noqa: BLE001
                    continue
                for s in own_idx.get("sources") or []:
                    rel_s = str(s.get("path") or "")
                    if not rel_s or rel_s.startswith("sources/proactive-context-"):
                        continue
                    dedup_f = f"{base_dir.resolve()}:{rel_s}"
                    if dedup_f in seen_src_files:
                        continue
                    seen_src_files.add(dedup_f)
                    excerpt = ""
                    try:
                        raw_txt = (base_dir / rel_s).read_text(encoding="utf-8", errors="replace")[:4000]
                        key_lines = [
                            ln.strip()
                            for ln in raw_txt.splitlines()
                            if ln.strip() and not ln.strip().startswith("```")
                        ][:5]
                        if key_lines:
                            excerpt = "｜摘要：" + " / ".join(key_lines)[:260]
                    except OSError:
                        excerpt = ""
                    ws_lines.append(
                        f"- [{lbl}] `{rel_s}` @{s.get('short_hash', '')}{excerpt}"
                    )
        if any("drafts" in s for s in ws_specs):
            for d in (brief.get("recent_drafts") or [])[:15]:
                ws_lines.append(
                    f"- [草稿 · {d.get('mission_title', '')}] `{d.get('path', '')}`"
                    f"（有效引用 {d.get('cited_claims', 0)}，缺口 {d.get('uncited_claims_count', 0)}）"
                )
        for gap in (brief.get("evidence_gaps") or [])[:10]:
            gap_msg = f"证据缺口 `{gap.get('draft_path', '')}` L{gap.get('line', '?')}：{gap.get('reason', '')}"
            ws_lines.append(f"- ⚠️ {gap_msg}")
            anomalies.append(gap_msg)
        if ws_lines:
            fact_count += len(ws_lines)
            sections.append(("工作区素材与草稿", ws_lines[:30]))
        else:
            missing.append(f"{','.join(ws_specs)}:工作区暂无新增素材或草稿")

    # 4. Pending approvals, OUTCOME_UNKNOWN outbox & mobile reconcile (`approvals:pending`)
    if "approvals:pending" in requested:
        checked.append("approvals:pending")
        appr_lines: list[str] = []
        try:
            for ap in runtime.list_approvals(status="AWAITING_APPROVAL", limit=20):
                line = f"待签批工具 `{ap.get('tool_name', '')}`（任务 {ap.get('mission_id', '')}，outbox={ap.get('outbox_id', '')}）"
                appr_lines.append(f"- {line}")
                anomalies.append(line)
            for ap in runtime.list_approvals(status="FAILED", limit=20):
                if ap.get("execution_phase") == "OUTCOME_UNKNOWN":
                    line = f"结果未知外部动作 `{ap.get('tool_name', '')}`（outbox={ap.get('outbox_id', '')}，需人工核实）"
                    appr_lines.append(f"- ⚠️ {line}")
                    anomalies.append(line)
        except Exception:  # noqa: BLE001
            pass
        try:
            for act in runtime.mobile.list_actions(status="AWAITING_APPROVAL", limit=15):
                line = f"待批准手机跨 App 动作 {act.get('target_app', '')}·{act.get('action_kind', '')}"
                appr_lines.append(f"- {line}")
                anomalies.append(line)
            for act in runtime.mobile.list_actions(status="RECONCILE_REQUIRED", limit=15):
                line = f"手机动作结果未知需核对 {act.get('target_app', '')}·{act.get('action_kind', '')}"
                appr_lines.append(f"- ⚠️ {line}")
                anomalies.append(line)
        except Exception:  # noqa: BLE001
            pass
        if appr_lines:
            fact_count += len(appr_lines)
            sections.append(("待审批与异常事项", appr_lines[:25]))
        else:
            sections.append(("待审批与异常事项", ["- 当前无待签批动作或结果未知记录。"]))

    # 5. Active & recent missions (`missions:active`, `missions:recent`)
    mission_specs = [s for s in requested if s.startswith("missions:")]
    if mission_specs:
        for spec in mission_specs:
            checked.append(spec)
        mission_lines: list[str] = []
        try:
            all_missions = runtime.list_missions(limit=30)
        except Exception:  # noqa: BLE001
            all_missions = []
        want_active = "missions:active" in mission_specs
        want_recent = "missions:recent" in mission_specs
        for m in all_missions:
            mid = str(m.get("mission_id") or "")
            if mid == mission_id:
                continue
            st = str(m.get("status") or "")
            title = str(m.get("title") or m.get("objective") or mid)[:80]
            updated_day = str(m.get("updated_at") or m.get("created_at") or "")[:10]
            is_active_issue = st in {"RUNNING", "PAUSED", "AWAITING_APPROVAL", "WAITING_EVENT", "FAILED"}
            if want_active and is_active_issue:
                blockers: list[str] = []
                try:
                    sessions = runtime.missions.list_sessions(mid)
                    for s in reversed(sessions):
                        prog = runtime.missions.load_progress(s)
                        if prog is not None:
                            blockers = list(prog.open_blockers[:3])
                            break
                except Exception:  # noqa: BLE001
                    pass
                b_txt = f"；阻塞：{'、'.join(blockers)}" if blockers else ""
                mission_lines.append(f"- [状态 {st}] {title}（{mid}）{b_txt}")
                if st in {"FAILED", "AWAITING_APPROVAL", "PAUSED"} or blockers:
                    anomalies.append(f"任务异常/阻塞：{title}（{st}{b_txt}）")
            elif want_recent and (not updated_day or updated_day in week_days):
                mission_lines.append(f"- [{updated_day or local_date} · {st}] {title}（{mid}）")
        if mission_lines:
            fact_count += len(mission_lines)
            sections.append(("任务进展与阻塞", mission_lines[:25]))
        else:
            sections.append(("任务进展与阻塞", ["- 当前无其他活跃或异常任务。"]))

    # Materialize verifiable read-only snapshot into `<mission_workspace>/sources/proactive-context-{date}.md`
    snapshot_rel = ""
    snapshot_hash = ""
    md_lines = [
        f"# 主动任务真实数据源快照（{local_date} · {tpl_id}）",
        "",
        f"- 已核查数据源：{', '.join(checked) or '无'}",
        f"- 缺失/空数据源：{', '.join(missing) or '无'}",
        f"- 检出异常/待关注数：{len(anomalies)}",
    ]
    for heading, body_lines in sections:
        md_lines.extend(["", f"## {heading}", *body_lines])
    if missing:
        md_lines.extend(["", "## 缺失或空数据源说明", *(f"- ⚠️ {m}" for m in missing)])
    snapshot_text = "\n".join(md_lines) + "\n"

    try:
        m_ws = runtime._mission_workspace_dir(mission_id)
        sources_dir = m_ws / "sources"
        sources_dir.mkdir(parents=True, exist_ok=True)
        snapshot_rel = f"sources/proactive-context-{local_date}.md"
        (m_ws / snapshot_rel).write_text(snapshot_text, encoding="utf-8")
        snapshot_hash = short_hash(sha256_text(snapshot_text))
    except Exception:  # noqa: BLE001
        snapshot_rel = ""
        snapshot_hash = ""

    # Build bounded context injected into trigger prompt
    ctx_parts = [
        "=== SYSTEM HARVESTED EVIDENCE SNAPSHOT ===",
        f"已核查数据源：{', '.join(checked)}",
        f"缺失/空数据源：{', '.join(missing) or '无'}",
        f"系统检出异常项（{len(anomalies)} 项）："
        + ("；".join(anomalies[:8]) if anomalies else "无异常"),
    ]
    if snapshot_rel and snapshot_hash:
        ctx_parts.append(
            f"可核验快照文件：`{snapshot_rel}` @{snapshot_hash}（生成报告引用其中事实时请使用精确格式 "
            f"`[来源: {snapshot_rel}#小节名 @{snapshot_hash}]`）"
        )
    ctx_parts.append(snapshot_text[:4500])

    return ProactiveEvidencePack(
        template_id=tpl_id,
        local_date=local_date,
        checked_sources=tuple(checked),
        missing_sources=tuple(missing),
        detected_anomalies=tuple(dict.fromkeys(anomalies)),
        fact_count=fact_count,
        snapshot_rel_path=snapshot_rel,
        snapshot_short_hash=snapshot_hash,
        rendered_context="\n".join(ctx_parts)[:5600],
    )
