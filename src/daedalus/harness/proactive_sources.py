# ruff: noqa: RUF001
"""Proactive data-source harvester for Dae-Wings scheduled task plans.

Deterministically collects real, time-scoped business facts BEFORE invoking the model:
- Explicit per-source status (`AVAILABLE` | `EMPTY` | `UNAVAILABLE` | `ERROR` | `TRUNCATED`)
  so query failures or unavailable required sources NEVER masquerade as "checked & all clear".
- Strict workspace boundary isolation: scans ONLY the scheduled mission's own `sources/`/`drafts/`
  and dedicated shared `<workspace_root>/sources/` (never recursing into sibling `dots_missions/*`).
- Bounded parallel read-only `git log` across authorized repositories.
- Content-hashed immutable snapshots (`sources/proactive-context-{date}-{short_hash}.md`) so
  same-day re-runs never overwrite previously cited evidence.
"""

from __future__ import annotations

import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from daedalus.harness.evidence import (
    MAX_SOURCE_UPLOAD_BYTES,
    SourceEvidenceError,
    audit_draft_evidence,
    read_utf8_exact,
    sha256_text,
    short_hash,
)
from daedalus.harness.triggers import TriggerPlan
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any, normalize_path

_ALLOWED_TEXT_SUFFIXES = frozenset({".md", ".txt", ".markdown", ".json", ".yaml", ".yml", ".csv"})
_SKIP_DIR_NAMES = frozenset({"dots_missions", ".service", "blobs", ".git", "__pycache__", ".venv", "node_modules"})


class SourceStatus(StrEnum):
    """Explicit collection outcome for a single requested proactive data source."""

    AVAILABLE = "AVAILABLE"
    EMPTY = "EMPTY"
    UNAVAILABLE = "UNAVAILABLE"
    ERROR = "ERROR"
    TRUNCATED = "TRUNCATED"


@dataclass(frozen=True, slots=True)
class SourceCheckResult:
    """Structured status for one harvested data source."""

    source: str
    status: SourceStatus
    required: bool = True
    detail: str = ""
    item_count: int = 0
    collected_count: int = 0
    retained_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status": self.status.value,
            "required": self.required,
            "detail": self.detail,
            "item_count": self.item_count,
            "collected_count": self.collected_count,
            "retained_count": self.retained_count,
        }


@dataclass(frozen=True, slots=True)
class ProactiveEvidencePack:
    """Real harvested business facts, anomalies, source statuses, and immutable snapshot handle."""

    template_id: str
    local_date: str
    checked_sources: tuple[str, ...] = ()
    missing_sources: tuple[str, ...] = ()
    failed_sources: tuple[str, ...] = ()
    unavailable_sources: tuple[str, ...] = ()
    required_missing_sources: tuple[str, ...] = ()
    truncated_sources: tuple[str, ...] = ()
    source_results: tuple[SourceCheckResult, ...] = ()
    detected_anomalies: tuple[str, ...] = ()
    fact_count: int = 0
    snapshot_rel_path: str = ""
    snapshot_short_hash: str = ""
    snapshot_total_chars: int = 0
    snapshot_injected_chars: int = 0
    rendered_context: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "local_date": self.local_date,
            "checked_sources": list(self.checked_sources),
            "missing_sources": list(self.missing_sources),
            "failed_sources": list(self.failed_sources),
            "unavailable_sources": list(self.unavailable_sources),
            "required_missing_sources": list(self.required_missing_sources),
            "truncated_sources": list(self.truncated_sources),
            "source_results": [r.to_dict() for r in self.source_results],
            "detected_anomalies": list(self.detected_anomalies),
            "fact_count": self.fact_count,
            "snapshot_rel_path": self.snapshot_rel_path,
            "snapshot_short_hash": self.snapshot_short_hash,
            "snapshot_total_chars": self.snapshot_total_chars,
            "snapshot_injected_chars": self.snapshot_injected_chars,
        }


def _is_source_required(template_id: str, spec: str) -> bool:
    if template_id == "hourly_patrol":
        return True
    if template_id == "weekly_report":
        return spec.startswith("git:") or "sources" in spec
    if template_id == "morning_brief":
        return spec == "approvals:pending"
    return True


def _run_readonly_git_log(
    repo_dir: Path,
    *,
    since_days: int = 7,
    limit: int = 25,
) -> tuple[bool, list[str], str]:
    """Read recent commit summaries from a local git repository without mutating it."""
    if not (repo_dir / ".git").exists():
        return False, [], "not_a_git_repo"
    since_arg = f"--since={max(1, int(since_days))}.days.ago"
    max_n = max(1, min(50, int(limit)))
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "log",
                since_arg,
                f"--max-count={max_n}",
                "--date=short",
                "--pretty=format:%h | %ad | %an | %s",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit_{proc.returncode}").strip()[:160]
            # An initialized empty repo with zero commits returns exit 128 "does not have any commits yet"
            if "does not have any commits yet" in err.lower():
                return True, [], ""
            return False, [], err
        return True, [line.strip() for line in proc.stdout.splitlines() if line.strip()], ""
    except (OSError, subprocess.SubprocessError) as exc:
        return False, [], f"{type(exc).__name__}: {str(exc)[:120]}"


def _scan_scoped_subdir(
    base_dir: Path,
    subdir_name: str,
    *,
    max_files: int = 20,
    skip_proactive_snapshots: bool = True,
) -> tuple[bool, list[tuple[str, str, str]], bool, str]:
    """Scan ONLY `<base_dir>/<subdir_name>` without recursing into sibling missions or symlinks.

    Returns `(ok, [(rel_path, short_hash, excerpt)], truncated, error_detail)`.
    """
    target_dir = base_dir / subdir_name
    if not target_dir.exists():
        return True, [], False, ""
    if not target_dir.is_dir() or target_dir.is_symlink():
        return False, [], False, f"{subdir_name} is not a regular directory"

    root_resolved = base_dir.resolve()
    found: list[tuple[str, str, str]] = []
    truncated = False
    try:
        candidates: list[tuple[str, Path]] = []
        for p in sorted(target_dir.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            resolved = p.resolve()
            if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
                continue
            rel = normalize_path(resolved.relative_to(root_resolved).as_posix())
            if not rel:
                continue
            rel_parts = tuple(rel.split("/"))
            if any(part in _SKIP_DIR_NAMES or part.startswith(".") for part in rel_parts):
                continue
            if matches_any(ALWAYS_DENIED_PATHS, rel):
                continue
            if resolved.suffix.lower() not in _ALLOWED_TEXT_SUFFIXES:
                continue
            if skip_proactive_snapshots and rel.startswith("sources/proactive-context-"):
                continue
            if resolved.stat().st_size > MAX_SOURCE_UPLOAD_BYTES:
                continue
            candidates.append((rel, resolved))
        if len(candidates) > max_files:
            truncated = True
            candidates = candidates[:max_files]
        for rel, resolved in candidates:
            try:
                raw_txt = read_utf8_exact(resolved)
            except (OSError, SourceEvidenceError):
                continue
            h = short_hash(sha256_text(raw_txt))
            key_lines = [
                ln.strip()
                for ln in raw_txt[:4000].splitlines()
                if ln.strip() and not ln.strip().startswith("```")
            ][:5]
            excerpt = ("｜摘要：" + " / ".join(key_lines)[:240]) if key_lines else ""
            found.append((rel, h, excerpt))
        return True, found, truncated, ""
    except OSError as exc:
        return False, [], False, f"{type(exc).__name__}: {str(exc)[:120]}"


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
    run_id: str = "",
) -> ProactiveEvidencePack:
    """Resolve a trigger plan's `data_sources` into real, verifiable, boundary-isolated facts."""
    tpl_id = plan.template_id if plan is not None else "custom"
    requested = list(plan.data_sources) if plan is not None and plan.data_sources else []
    if not requested:
        return ProactiveEvidencePack(template_id=tpl_id, local_date=local_date)

    results: list[SourceCheckResult] = []
    anomalies: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    fact_count = 0

    anchor_dt = _parse_local_date(local_date)
    yesterday_iso = (anchor_dt - timedelta(days=1)).strftime("%Y-%m-%d")
    week_days = {(anchor_dt - timedelta(days=d)).strftime("%Y-%m-%d") for d in range(7)}

    mission_ws: Path | None = None
    try:
        mission_ws = runtime._mission_workspace_dir(mission_id)
    except Exception:  # noqa: BLE001
        mission_ws = None
    runtime_ws: Path | None = (
        Path(runtime.workspace_root).expanduser().resolve()
        if getattr(runtime, "workspace_root", None) is not None
        else None
    )

    # 1. Git commits (`git:week`, `git:today`) — bounded parallel execution, explicit error vs empty
    git_specs = [s for s in requested if s.startswith("git:")]
    if git_specs:
        since_days = 1 if all(s == "git:today" for s in git_specs) else 7
        candidate_repos: list[tuple[str, Path]] = []
        seen_paths: set[str] = set()
        git_discovery_error = ""
        try:
            for src in runtime.radar.list_sources():
                if src.get("kind") == "git_repo" and src.get("enabled", True) and src.get("path"):
                    p = Path(str(src["path"])).expanduser().resolve()
                    if str(p) not in seen_paths and (p / ".git").exists():
                        seen_paths.add(str(p))
                        candidate_repos.append((str(src.get("label") or p.name), p))
        except Exception as exc:  # noqa: BLE001
            git_discovery_error = f"radar_sources_error: {type(exc).__name__}: {str(exc)[:120]}"

        for ws_cand in (runtime_ws, mission_ws):
            if ws_cand is not None and str(ws_cand) not in seen_paths and (ws_cand / ".git").exists():
                seen_paths.add(str(ws_cand))
                candidate_repos.append((ws_cand.name, ws_cand))

        repos_capped = candidate_repos[:6]
        git_lines: list[str] = []
        git_errors: list[str] = [git_discovery_error] if git_discovery_error else []
        git_truncated = len(candidate_repos) > 6

        if repos_capped:
            if len(repos_capped) == 1:
                lbl, rp = repos_capped[0]
                ok, commits, err = _run_readonly_git_log(rp, since_days=since_days, limit=20)
                if not ok:
                    git_errors.append(f"{lbl}: {err}")
                else:
                    if len(commits) >= 20:
                        git_truncated = True
                    for c in commits:
                        git_lines.append(f"- [{lbl}] {c}")
            else:
                with ThreadPoolExecutor(max_workers=min(4, len(repos_capped))) as ex:
                    futs = [
                        (lbl, ex.submit(_run_readonly_git_log, rp, since_days=since_days, limit=20))
                        for lbl, rp in repos_capped
                    ]
                    for lbl, fut in futs:
                        ok, commits, err = fut.result()
                        if not ok:
                            git_errors.append(f"{lbl}: {err}")
                        else:
                            if len(commits) >= 20:
                                git_truncated = True
                            for c in commits:
                                git_lines.append(f"- [{lbl}] {c}")

        git_retained = min(len(git_lines), 30)
        eff_git_truncated = git_truncated or (len(git_lines) > 30)
        for spec in git_specs:
            req = _is_source_required(tpl_id, spec)
            if git_errors:
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.ERROR,
                        required=req,
                        detail="; ".join(git_errors[:2]),
                        item_count=len(git_lines),
                        collected_count=len(git_lines),
                        retained_count=git_retained,
                    )
                )
            elif not repos_capped:
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.UNAVAILABLE,
                        required=req,
                        detail="未配置可用 Git 仓库",
                        item_count=0,
                    )
                )
            elif git_lines:
                detail_msg = (
                    f"共采集 {len(git_lines)} 条提交，快照保留前 {git_retained} 条（已截断）"
                    if eff_git_truncated
                    else f"共读取 {len(git_lines)} 条提交"
                )
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.TRUNCATED if eff_git_truncated else SourceStatus.AVAILABLE,
                        required=req,
                        detail=detail_msg,
                        item_count=len(git_lines),
                        collected_count=len(git_lines),
                        retained_count=git_retained,
                    )
                )
            else:
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.EMPTY,
                        required=req,
                        detail="时间范围内无 Git 提交",
                        item_count=0,
                    )
                )
        if git_lines:
            fact_count += len(git_lines)
            sections.append(("Git 提交记录", git_lines[:30]))

    # 2. Activity Radar (`radar:yesterday`, `radar:today`, `radar:week`)
    radar_specs = [s for s in requested if s.startswith("radar:")]
    if radar_specs:
        radar_error = ""
        items: list[dict[str, Any]] = []
        try:
            snap = runtime.get_radar_snapshot(scan=False)
            items = list(snap.get("items") or [])
        except Exception as exc:  # noqa: BLE001
            radar_error = f"{type(exc).__name__}: {str(exc)[:120]}"

        if radar_error:
            for spec in radar_specs:
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.ERROR,
                        required=_is_source_required(tpl_id, spec),
                        detail=radar_error,
                    )
                )
        else:
            want_days: set[str] = set()
            for spec in radar_specs:
                if spec == "radar:yesterday":
                    want_days.add(yesterday_iso)
                elif spec == "radar:today":
                    want_days.add(local_date)
                else:
                    want_days.update(week_days)
            radar_lines: list[str] = []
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
            radar_truncated = len(radar_lines) > 30
            radar_retained = min(len(radar_lines), 30)
            for spec in radar_specs:
                st_enum = (
                    SourceStatus.TRUNCATED
                    if radar_truncated
                    else (SourceStatus.AVAILABLE if radar_lines else SourceStatus.EMPTY)
                )
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=st_enum,
                        required=_is_source_required(tpl_id, spec),
                        detail=f"共 {len(radar_lines)} 条雷达记录" if radar_lines else "时间范围内无活动雷达记录",
                        item_count=len(radar_lines),
                        collected_count=len(radar_lines),
                        retained_count=radar_retained,
                    )
                )
            if radar_lines:
                fact_count += len(radar_lines)
                sections.append(("活动雷达摘要", radar_lines[:30]))

    # 3. Scoped Workspace Sources & Drafts — strictly isolated to current mission + dedicated shared subdir
    ws_specs = [s for s in requested if s.startswith("workspace:")]
    if ws_specs:
        for spec in ws_specs:
            req = _is_source_required(tpl_id, spec)
            if "sources" in spec:
                src_lines: list[str] = []
                src_errors: list[str] = []
                src_truncated = False
                seen_src_keys: set[str] = set()
                scan_targets: list[tuple[str, Path]] = []
                if mission_ws is not None and mission_ws.is_dir():
                    scan_targets.append(("本任务素材", mission_ws))
                # Only scan a dedicated `<workspace_root>/sources/` folder (NEVER sibling `dots_missions/*`!)
                if runtime_ws is not None and (runtime_ws / "sources").is_dir():
                    if mission_ws is None or runtime_ws != mission_ws.resolve():
                        scan_targets.append(("共享素材", runtime_ws))
                for lbl, base_dir in scan_targets:
                    ok, entries, trunc, err = _scan_scoped_subdir(
                        base_dir,
                        "sources",
                        max_files=20,
                        skip_proactive_snapshots=True,
                    )
                    if not ok:
                        src_errors.append(f"{lbl}: {err}")
                        continue
                    if trunc:
                        src_truncated = True
                    for rel_s, h, excerpt in entries:
                        dedup_k = f"{base_dir.resolve()}:{rel_s}"
                        if dedup_k in seen_src_keys:
                            continue
                        seen_src_keys.add(dedup_k)
                        src_lines.append(f"- [{lbl}] `{rel_s}` @{h}{excerpt}")
                src_retained = min(len(src_lines), 25)
                eff_src_truncated = src_truncated or (len(src_lines) > 25)
                if src_errors:
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=SourceStatus.ERROR,
                            required=req,
                            detail="; ".join(src_errors[:2]),
                            item_count=len(src_lines),
                            collected_count=len(src_lines),
                            retained_count=src_retained,
                        )
                    )
                elif src_lines:
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=SourceStatus.TRUNCATED if eff_src_truncated else SourceStatus.AVAILABLE,
                            required=req,
                            detail=f"共读取 {len(src_lines)} 份素材",
                            item_count=len(src_lines),
                            collected_count=len(src_lines),
                            retained_count=src_retained,
                        )
                    )
                    fact_count += len(src_lines)
                    sections.append(("工作区素材与待办", src_lines[:25]))
                else:
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=SourceStatus.EMPTY,
                            required=req,
                            detail="授权素材目录暂无文件",
                            item_count=0,
                        )
                    )
            elif "drafts" in spec:
                draft_lines: list[str] = []
                draft_errors: list[str] = []
                draft_truncated = False
                if mission_ws is not None and mission_ws.is_dir():
                    ok, entries, trunc, err = _scan_scoped_subdir(
                        mission_ws,
                        "drafts",
                        max_files=15,
                        skip_proactive_snapshots=False,
                    )
                    if not ok:
                        draft_errors.append(err)
                    else:
                        if trunc:
                            draft_truncated = True
                        for rel_d, h, _excerpt in entries:
                            gap_note = ""
                            try:
                                raw_d = read_utf8_exact(mission_ws / rel_d)[:100_000]
                                aud = audit_draft_evidence(mission_ws, rel_d, raw_d)
                                cited_n = int(aud.get("cited_claims") or 0)
                                uncited_n = int(aud.get("uncited_claims_count") or 0)
                                gap_note = f"（有效引用 {cited_n}，缺口 {uncited_n}）"
                            except (OSError, SourceEvidenceError):
                                pass
                            draft_lines.append(f"- [本任务草稿] `{rel_d}` @{h}{gap_note}")
                if draft_errors:
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=SourceStatus.ERROR,
                            required=req,
                            detail="; ".join(draft_errors[:2]),
                        )
                    )
                elif draft_lines:
                    draft_retained = min(len(draft_lines), 15)
                    eff_draft_trunc = draft_truncated or (len(draft_lines) > 15)
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=SourceStatus.TRUNCATED if eff_draft_trunc else SourceStatus.AVAILABLE,
                            required=req,
                            detail=f"共 {len(draft_lines)} 份本任务草稿",
                            item_count=len(draft_lines),
                            collected_count=len(draft_lines),
                            retained_count=draft_retained,
                        )
                    )
                    fact_count += len(draft_lines)
                    sections.append(("历史草稿参考", draft_lines[:15]))
                else:
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=SourceStatus.EMPTY,
                            required=req,
                            detail="本任务暂无历史草稿",
                            item_count=0,
                        )
                    )
            else:
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.UNAVAILABLE,
                        required=req,
                        detail=f"未识别的工作区数据源：{spec}",
                    )
                )

    # 4. Pending approvals, OUTCOME_UNKNOWN outbox & mobile reconcile (`approvals:pending`)
    if "approvals:pending" in requested:
        req = _is_source_required(tpl_id, "approvals:pending")
        appr_lines: list[str] = []
        appr_errors: list[str] = []
        appr_truncated = False
        try:
            outbox_pending = list(runtime.list_approvals(status="AWAITING_APPROVAL", limit=21))
            if len(outbox_pending) > 20:
                appr_truncated = True
                outbox_pending = outbox_pending[:20]
            for ap in outbox_pending:
                line = (
                    f"待签批工具 `{ap.get('tool_name', '')}`"
                    f"（任务 {ap.get('mission_id', '')}，outbox={ap.get('outbox_id', '')}）"
                )
                appr_lines.append(f"- {line}")
                anomalies.append(line)
            outbox_failed = list(runtime.list_approvals(status="FAILED", limit=21))
            if len(outbox_failed) > 20:
                appr_truncated = True
                outbox_failed = outbox_failed[:20]
            for ap in outbox_failed:
                if ap.get("execution_phase") == "OUTCOME_UNKNOWN":
                    line = (
                        f"结果未知外部动作 `{ap.get('tool_name', '')}`"
                        f"（outbox={ap.get('outbox_id', '')}，需人工核实）"
                    )
                    appr_lines.append(f"- ⚠️ {line}")
                    anomalies.append(line)
        except Exception as exc:  # noqa: BLE001
            appr_errors.append(f"outbox_query_error: {type(exc).__name__}: {str(exc)[:100]}")

        try:
            mob_pending = list(runtime.mobile.list_actions(status="AWAITING_APPROVAL", limit=16))
            if len(mob_pending) > 15:
                appr_truncated = True
                mob_pending = mob_pending[:15]
            for act in mob_pending:
                line = f"待批准手机跨 App 动作 {act.get('target_app', '')}·{act.get('action_kind', '')}"
                appr_lines.append(f"- {line}")
                anomalies.append(line)
            mob_rec = list(runtime.mobile.list_actions(status="RECONCILE_REQUIRED", limit=16))
            if len(mob_rec) > 15:
                appr_truncated = True
                mob_rec = mob_rec[:15]
            for act in mob_rec:
                line = f"手机动作结果未知需核对 {act.get('target_app', '')}·{act.get('action_kind', '')}"
                appr_lines.append(f"- ⚠️ {line}")
                anomalies.append(line)
        except Exception as exc:  # noqa: BLE001
            appr_errors.append(f"mobile_query_error: {type(exc).__name__}: {str(exc)[:100]}")

        if appr_errors:
            results.append(
                SourceCheckResult(
                    source="approvals:pending",
                    status=SourceStatus.ERROR,
                    required=req,
                    detail="; ".join(appr_errors[:2]),
                    item_count=len(appr_lines),
                )
            )
            sections.append(("待审批与异常事项", [f"- ⚠️ 审批数据源查询失败：{'; '.join(appr_errors[:2])}"]))
        else:
            appr_retained = min(len(appr_lines), 25)
            eff_appr_truncated = appr_truncated or (len(appr_lines) > 25)
            st_appr = (
                SourceStatus.TRUNCATED
                if eff_appr_truncated
                else (SourceStatus.AVAILABLE if appr_lines else SourceStatus.EMPTY)
            )
            results.append(
                SourceCheckResult(
                    source="approvals:pending",
                    status=st_appr,
                    required=req,
                    detail=(
                        f"已截断：采集 {len(appr_lines)} 条待处理审批/异常，保留前 {appr_retained} 条"
                        if eff_appr_truncated
                        else (f"共 {len(appr_lines)} 条待处理审批/异常" if appr_lines else "无待签批动作或结果未知记录")
                    ),
                    item_count=len(appr_lines),
                    collected_count=len(appr_lines),
                    retained_count=appr_retained,
                )
            )
            if appr_lines:
                fact_count += len(appr_lines)
                sections.append(("待审批与异常事项", appr_lines[:25]))
            else:
                sections.append(("待审批与异常事项", ["- 当前无待签批动作或结果未知记录。"]))

    # 5. Active & recent missions (`missions:active`, `missions:recent`)
    mission_specs = [s for s in requested if s.startswith("missions:")]
    if mission_specs:
        mission_lines: list[str] = []
        active_statuses = ("RUNNING", "PAUSED", "AWAITING_APPROVAL", "WAITING_EVENT", "FAILED")
        for spec in mission_specs:
            req = _is_source_required(tpl_id, spec)
            try:
                if spec == "missions:active":
                    try:
                        rows_m = list(runtime.list_missions(limit=51, statuses=active_statuses))
                    except TypeError:
                        rows_m = list(runtime.list_missions(limit=51))
                    trunc_m = len(rows_m) > 50
                    rows_m = rows_m[:50]
                    spec_count = 0
                    for m in rows_m:
                        mid = str(m.get("mission_id") or "")
                        if mid == mission_id:
                            continue
                        st = str(m.get("status") or "")
                        if st not in active_statuses:
                            continue
                        title = str(m.get("title") or m.get("objective") or mid)[:80]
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
                        spec_count += 1
                        if st in {"FAILED", "AWAITING_APPROVAL", "PAUSED"} or blockers:
                            anomalies.append(f"任务异常/阻塞：{title}（{st}{b_txt}）")
                    st_spec = (
                        SourceStatus.TRUNCATED
                        if trunc_m
                        else (SourceStatus.AVAILABLE if spec_count else SourceStatus.EMPTY)
                    )
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=st_spec,
                            required=req,
                            detail=(
                                f"已截断：前 {spec_count} 条异常/活跃任务（超过 50 条上限）"
                                if trunc_m
                                else (f"共 {spec_count} 条任务记录" if spec_count else "当前无其他活跃或异常任务")
                            ),
                            item_count=spec_count,
                        )
                    )
                else:
                    rows_r = list(runtime.list_missions(limit=31))
                    trunc_r = len(rows_r) > 30
                    rows_r = rows_r[:30]
                    spec_count = 0
                    for m in rows_r:
                        mid = str(m.get("mission_id") or "")
                        if mid == mission_id:
                            continue
                        st = str(m.get("status") or "")
                        title = str(m.get("title") or m.get("objective") or mid)[:80]
                        updated_day = str(m.get("updated_at") or m.get("created_at") or "")[:10]
                        if not updated_day or updated_day in week_days:
                            mission_lines.append(f"- [{updated_day or local_date} · {st}] {title}（{mid}）")
                            spec_count += 1
                    st_spec = (
                        SourceStatus.TRUNCATED
                        if trunc_r
                        else (SourceStatus.AVAILABLE if spec_count else SourceStatus.EMPTY)
                    )
                    results.append(
                        SourceCheckResult(
                            source=spec,
                            status=st_spec,
                            required=req,
                            detail=(
                                f"已截断：前 {spec_count} 条近期任务"
                                if trunc_r
                                else (f"共 {spec_count} 条近期任务" if spec_count else "当前无其他活跃或异常任务")
                            ),
                            item_count=spec_count,
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                results.append(
                    SourceCheckResult(
                        source=spec,
                        status=SourceStatus.ERROR,
                        required=req,
                        detail=f"missions_query_error: {type(exc).__name__}: {str(exc)[:100]}",
                    )
                )
        mission_cap_truncated = len(mission_lines) > 25
        if mission_cap_truncated:
            results = [
                SourceCheckResult(
                    source=r.source,
                    status=(
                        SourceStatus.TRUNCATED
                        if (r.source.startswith("missions:") and r.status is SourceStatus.AVAILABLE)
                        else r.status
                    ),
                    required=r.required,
                    detail=r.detail,
                    item_count=r.item_count,
                    collected_count=r.collected_count or r.item_count,
                    retained_count=min(r.item_count, 25) if r.source.startswith("missions:") else r.retained_count,
                )
                for r in results
            ]
        if mission_lines:
            fact_count += len(mission_lines)
            sections.append(("任务进展与阻塞", mission_lines[:25]))
        else:
            sections.append(("任务进展与阻塞", ["- 当前无其他活跃或异常任务。"]))

    # Aggregate authoritative status buckets using canonical source specs (details stay in source_results)
    checked = [
        r.source
        for r in results
        if r.status in {SourceStatus.AVAILABLE, SourceStatus.EMPTY, SourceStatus.TRUNCATED}
    ]
    failed = [r.source for r in results if r.status is SourceStatus.ERROR]
    failed_details = [f"{r.source}:{r.detail}" if r.detail else r.source for r in results if r.status is SourceStatus.ERROR]
    unavailable = [r.source for r in results if r.status is SourceStatus.UNAVAILABLE]
    truncated_list = [r.source for r in results if r.status is SourceStatus.TRUNCATED]
    unavailable_details = [
        f"{r.source}:{r.detail}" if r.detail else r.source
        for r in results
        if r.status is SourceStatus.UNAVAILABLE
    ]
    missing_all = [
        r.source
        for r in results
        if r.status in {SourceStatus.ERROR, SourceStatus.UNAVAILABLE, SourceStatus.EMPTY}
    ]
    required_missing: list[str] = []
    for r in results:
        if r.status in {SourceStatus.ERROR, SourceStatus.UNAVAILABLE} and r.required:
            required_missing.append(r.source)
    # For deliverable report templates (non-patrol), if ALL requested sources yielded 0 facts,
    # flag all empty sources as required_missing so reports cannot claim VERIFIED on empty air.
    if tpl_id != "hourly_patrol" and fact_count == 0 and not required_missing and missing_all:
        required_missing.extend(missing_all)

    # Materialize IMMUTABLE versioned snapshot: `sources/proactive-context-{date}-{short_hash}.md`
    status_lines = [
        f"- `{r.source}` -> **{r.status.value}**"
        + ("（必要）" if r.required else "（可选）")
        + (f"：{r.detail}" if r.detail else "")
        for r in results
    ]
    md_lines = [
        f"# 主动任务真实数据源快照（{local_date} · {tpl_id}）",
        "",
        f"- 批次运行 ID：{run_id or 'manual'}",
        f"- 成功核查数据源：{', '.join(checked) or '无'}",
        f"- 查询失败数据源：{', '.join(failed_details) or '无'}",
        f"- 不可用数据源：{', '.join(unavailable_details) or '无'}",
        f"- 检出异常/待关注数：{len(anomalies)}",
        "",
        "## 数据源核查状态",
        *status_lines,
    ]
    for heading, body_lines in sections:
        md_lines.extend(["", f"## {heading}", *body_lines])
    if failed_details or unavailable_details:
        md_lines.extend(
            [
                "",
                "## 数据采集异常与缺失说明",
                *(f"- ⚠️ 失败：{m}" for m in failed_details),
                *(f"- ⚠️ 不可用：{m}" for m in unavailable_details),
            ]
        )
    snapshot_text = "\n".join(md_lines) + "\n"
    snapshot_hash = short_hash(sha256_text(snapshot_text))
    snapshot_rel = ""

    if mission_ws is not None:
        try:
            sources_dir = mission_ws / "sources"
            sources_dir.mkdir(parents=True, exist_ok=True)
            # Immutable content-hashed filename preserves byte-exact UTF-8 across Windows/POSIX!
            snapshot_rel = f"sources/proactive-context-{local_date}-{snapshot_hash}.md"
            target_snap = mission_ws / snapshot_rel
            if not target_snap.exists():
                target_snap.write_bytes(snapshot_text.encode("utf-8"))
        except OSError:
            snapshot_rel = ""

    snapshot_total_chars = len(snapshot_text)
    injected_snapshot = snapshot_text[:3200]
    snapshot_injected_chars = len(injected_snapshot)
    ctx_parts = [
        "=== SYSTEM HARVESTED EVIDENCE SNAPSHOT ===",
        f"成功核查数据源：{', '.join(checked) or '无'}",
        f"查询失败数据源：{', '.join(failed_details) or '无'}",
        f"不可用/缺失必要数据源：{', '.join(required_missing) or '无'}",
        f"存在范围截断数据源：{', '.join(truncated_list) or '无'}",
        f"系统检出异常项（{len(anomalies)} 项）："
        + ("；".join(anomalies[:8]) if anomalies else "无异常"),
    ]
    if snapshot_total_chars > snapshot_injected_chars:
        ctx_parts.append(
            f"快照篇幅说明：完整证据共 {snapshot_total_chars} 字符，本轮直接注入前 {snapshot_injected_chars} 字符（未完整展示部分需通过 `fs_read` 读取 `{snapshot_rel or 'sources/'}`）。"
        )
    if snapshot_rel and snapshot_hash:
        ctx_parts.append(
            f"不可变证据快照：`{snapshot_rel}` @{snapshot_hash}（引用其中事实时请使用精确格式 "
            f"`[来源: {snapshot_rel}#小节名 @{snapshot_hash}]`；完整内容可按需 `fs_read`）"
        )
    ctx_parts.append(injected_snapshot)

    return ProactiveEvidencePack(
        template_id=tpl_id,
        local_date=local_date,
        checked_sources=tuple(checked),
        missing_sources=tuple(missing_all),
        failed_sources=tuple(failed),
        unavailable_sources=tuple(unavailable),
        required_missing_sources=tuple(dict.fromkeys(required_missing)),
        truncated_sources=tuple(truncated_list),
        source_results=tuple(results),
        detected_anomalies=tuple(dict.fromkeys(anomalies)),
        fact_count=fact_count,
        snapshot_rel_path=snapshot_rel,
        snapshot_short_hash=snapshot_hash,
        snapshot_total_chars=snapshot_total_chars,
        snapshot_injected_chars=snapshot_injected_chars,
        rendered_context="\n".join(ctx_parts),
    )
