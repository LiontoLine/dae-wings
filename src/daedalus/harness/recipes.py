"""Composable multi-step Workflow Recipes and Obsidian stale-citation incremental sync.

Keeps orchestration clean and modular outside `DotsRuntime`:
- `RecipeCatalog` manages curated built-in recipes plus operator-defined custom recipes
  persisted atomically in `<workspace>/.service/recipes.json` (`0o600`).
- `run_recipe` harvests live evidence via `harvest_proactive_evidence`, renders a deterministic
  numbered multi-step execution prompt, and runs inside a least-privilege mission session.
- `bind_recipe_to_trigger` turns any recipe into a scheduled Cron/Interval or signed Webhook trigger.
- `execute_stale_citation_sync` computes a deterministic unified diff between the archived historical
  Obsidian/source version and the current file, then dispatches a surgical, reversible `fs_write`
  revision limited strictly to the affected draft sections (with persistent undo snapshot).
"""

from __future__ import annotations

import difflib
import json
import os
import re
import threading
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.domain.pathglob import normalize_path
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import MissionConstraints, TriggerKind
from daedalus.harness.proactive_sources import harvest_proactive_evidence
from daedalus.harness.triggers import resolve_plan_output_path
from daedalus.infrastructure.fs_atomic import atomic_json

_RECIPE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_VALID_CATEGORIES = frozenset({"report", "obsidian", "engineering", "automation", "critique", "custom"})
_VALID_ROLES = frozenset({"general", "report", "notes", "coder"})
_VALID_EFFORTS = frozenset({"low", "medium", "high"})
_VALID_CAPS = frozenset({"files_read", "files_write", "files_delete", "memory", "web", "shell", "code", "mcp"})


class RecipeError(DaedalusError, ValueError):
    code = "recipe_error"


class RecipeNotFoundError(RecipeError):
    code = "recipe_not_found"


@dataclass(frozen=True, slots=True)
class RecipeStep:
    """One explicit stage inside a multi-step Workflow Recipe."""

    step_id: str
    title: str
    instruction: str
    expected_output: str = ""
    requires_approval: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "title": self.title,
            "instruction": self.instruction,
            "expected_output": self.expected_output,
            "requires_approval": bool(self.requires_approval),
        }

    @staticmethod
    def from_dict(raw: dict[str, Any], *, index: int) -> RecipeStep:
        if not isinstance(raw, dict):
            raise RecipeError(f"recipe step #{index + 1} must be an object")
        title = str(raw.get("title") or "").strip()[:100]
        instruction = str(raw.get("instruction") or "").strip()[:800]
        if not title or not instruction:
            raise RecipeError(f"recipe step #{index + 1} requires non-empty title and instruction")
        sid = str(raw.get("step_id") or f"step_{index + 1}").strip()[:48]
        return RecipeStep(
            step_id=sid,
            title=title,
            instruction=instruction,
            expected_output=str(raw.get("expected_output") or "").strip()[:240],
            requires_approval=bool(raw.get("requires_approval", False)),
        )


@dataclass(frozen=True, slots=True)
class WorkflowRecipe:
    """Declarative multi-step personal workflow recipe."""

    recipe_id: str
    name: str
    description: str
    category: str
    steps: tuple[RecipeStep, ...]
    data_sources: tuple[str, ...] = ()
    enabled_capabilities: tuple[str, ...] = ("files_read", "files_write", "memory")
    role_preset: str = "general"
    thinking_effort: str = "medium"
    output_path: str = ""
    completion_criteria: str = ""
    schedule_kind: str = ""
    schedule_spec: str = ""
    token_budget: int = 40_000
    builtin: bool = False
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipe_id": self.recipe_id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "steps": [s.to_dict() for s in self.steps],
            "data_sources": list(self.data_sources),
            "enabled_capabilities": list(self.enabled_capabilities),
            "role_preset": self.role_preset,
            "thinking_effort": self.thinking_effort,
            "output_path": self.output_path,
            "completion_criteria": self.completion_criteria,
            "schedule_kind": self.schedule_kind,
            "schedule_spec": self.schedule_spec,
            "token_budget": int(self.token_budget),
            "builtin": bool(self.builtin),
            "updated_at": self.updated_at,
        }

    @staticmethod
    def from_dict(raw: dict[str, Any], *, builtin: bool = False) -> WorkflowRecipe:
        raw_id = str(raw.get("recipe_id") or "").strip().lower()
        recipe_id = raw_id if raw_id else f"rcp_{new_id('r')[-12:]}"
        if not _RECIPE_ID_RE.match(recipe_id):
            raise RecipeError(f"recipe_id must match ^[a-z0-9][a-z0-9_-]{{0,47}}$ (got {raw_id!r})")
        name = str(raw.get("name") or "").strip()[:100]
        if not name:
            raise RecipeError("recipe name must be non-empty")
        description = str(raw.get("description") or "").strip()[:400]
        category = str(raw.get("category") or "custom").strip().lower()
        if category not in _VALID_CATEGORIES:
            category = "custom"
        raw_steps = raw.get("steps") or ()
        if not isinstance(raw_steps, list) or not (1 <= len(raw_steps) <= 12):
            raise RecipeError("recipe requires 1–12 steps")
        steps = tuple(RecipeStep.from_dict(item, index=i) for i, item in enumerate(raw_steps))
        data_sources = tuple(dict.fromkeys(str(s).strip()[:160] for s in (raw.get("data_sources") or ()) if str(s).strip()))
        caps_raw = [str(c).strip().lower() for c in (raw.get("enabled_capabilities") or ("files_read", "files_write", "memory")) if str(c).strip()]
        caps = tuple(dict.fromkeys(c for c in caps_raw if c in _VALID_CAPS)) or ("files_read", "memory")
        role = str(raw.get("role_preset") or "general").strip().lower()
        if role not in _VALID_ROLES:
            role = "general"
        effort = str(raw.get("thinking_effort") or "medium").strip().lower()
        if effort not in _VALID_EFFORTS:
            effort = "medium"
        output_path = str(raw.get("output_path") or "").strip()[:240]
        completion_criteria = str(raw.get("completion_criteria") or "").strip()[:500]
        schedule_kind = str(raw.get("schedule_kind") or "").strip().lower()
        if schedule_kind and schedule_kind not in {"cron", "interval", "file_watch", "webhook"}:
            raise RecipeError(f"unsupported schedule_kind: {schedule_kind!r}")
        schedule_spec = str(raw.get("schedule_spec") or "").strip()[:240]
        token_budget = max(4_000, min(int(raw.get("token_budget", 40_000) or 40_000), 200_000))
        return WorkflowRecipe(
            recipe_id=recipe_id,
            name=name,
            description=description,
            category=category,
            steps=steps,
            data_sources=data_sources,
            enabled_capabilities=caps,
            role_preset=role,
            thinking_effort=effort,
            output_path=output_path,
            completion_criteria=completion_criteria,
            schedule_kind=schedule_kind,
            schedule_spec=schedule_spec,
            token_budget=token_budget,
            builtin=builtin,
            updated_at=str(raw.get("updated_at") or utc_now()),
        )


BUILTIN_WORKFLOW_RECIPES: tuple[WorkflowRecipe, ...] = (
    WorkflowRecipe(
        recipe_id="weekly_eng_digest",
        name="工程与知识周报流水线",
        description="串联活动雷达本周产出、Obsidian/素材笔记与未结待办，输出带精确来源标注的周报草稿。",
        category="report",
        steps=(
            RecipeStep(
                "collect_sources",
                "采集本周动态与素材",
                "使用 `source_search(action='list')` 盘点可用只读笔记，结合已注入的活动雷达和待办上下文梳理本周关键进展。",
            ),
            RecipeStep(
                "extract_risks",
                "核验未闭环事项与冲突",
                "逐项列出未关闭行动项、待人工确认决策以及多份文档间的冲突信息（显式标出 ⚠️ 冲突待确认）。",
            ),
            RecipeStep(
                "write_draft",
                "落盘带出处周报草稿",
                "使用 `fs_write` 将结构化周报写入目标草稿路径，确保每条关键结论附带 `[来源: path#heading @hash]`。",
                expected_output="drafts/weekly/weekly-digest-{date}.md",
            ),
        ),
        data_sources=("git:week", "radar:week", "workspace:sources/", "workspace:drafts/", "approvals:pending"),
        enabled_capabilities=("files_read", "files_write", "memory"),
        role_preset="report",
        thinking_effort="medium",
        output_path="drafts/weekly/weekly-digest-{date}.md",
        completion_criteria="写入非空周报草稿，包含核心结论、量化产出、风险阻塞与下周计划，所有引用均带有效 @hash。",
        schedule_kind="cron",
        schedule_spec="0 17 * * 5",
        token_budget=50_000,
        builtin=True,
    ),
    WorkflowRecipe(
        recipe_id="obsidian_stale_audit",
        name="Obsidian 知识库一致性与过期引用巡检",
        description="对照工作区草稿与最新 Obsidian 笔记版本，自动找出已漂移引用、矛盾数据与遗漏待办并给出局部修订方案。",
        category="obsidian",
        steps=(
            RecipeStep(
                "scan_vault",
                "索引最新笔记快照",
                "调用 `source_search(action='list')` 与 `source_search(action='tasks')` 获取最新笔记哈希与未完待办。",
            ),
            RecipeStep(
                "audit_drafts",
                "逐篇比对草稿引用",
                "用 `fs_list` 与 `fs_read` 检查 `drafts/` 下草稿中的 `[来源: ... @hash]` 是否与最新笔记内容一致。",
            ),
            RecipeStep(
                "emit_audit",
                "生成一致性巡检与修订清单",
                "使用 `fs_write` 写入巡检报告，逐条列出受影响草稿、旧值 vs 新值与建议修订段落。",
                expected_output="drafts/obsidian-audit-{date}.md",
            ),
        ),
        data_sources=("workspace:sources/", "workspace:drafts/", "radar:today"),
        enabled_capabilities=("files_read", "files_write", "memory"),
        role_preset="notes",
        thinking_effort="medium",
        output_path="drafts/obsidian-audit-{date}.md",
        completion_criteria="准确列出全部过期或失配引用，不得修改任何只读原始笔记。",
        schedule_kind="cron",
        schedule_spec="0 9 * * 1-5",
        token_budget=35_000,
        builtin=True,
    ),
    WorkflowRecipe(
        recipe_id="morning_triage",
        name="晨间情报与跨端待办分诊",
        description="聚合昨日雷达、手机分享收件箱、待签批动作与近期承诺，生成 3 分钟可读的今日优先行动单。",
        category="automation",
        steps=(
            RecipeStep("gather_signals", "汇总昨日产出与待处理队列", "结合活动雷达、待签批列表与近期素材提炼今日最急迫的 3 件事。"),
            RecipeStep("prioritize", "划分 P0 立即处理 / P1 今日推进 / 等待外部", "对缺负责人或截止日期的事项明确标注「未明确」，绝不编造日期。"),
            RecipeStep(
                "publish_brief",
                "生成今日分诊行动单",
                "通过 `fs_write` 写入今日晨间行动单供快速核对。",
                expected_output="drafts/daily/morning-triage-{date}.md",
            ),
        ),
        data_sources=("radar:yesterday", "workspace:sources/", "approvals:pending"),
        enabled_capabilities=("files_read", "files_write", "memory"),
        role_preset="notes",
        thinking_effort="low",
        output_path="drafts/daily/morning-triage-{date}.md",
        completion_criteria="写入精炼的今日优先行动单并给出每项的来源依据。",
        schedule_kind="cron",
        schedule_spec="0 9 * * 1-5",
        token_budget=24_000,
        builtin=True,
    ),
    WorkflowRecipe(
        recipe_id="red_team_critique",
        name="严格只读双视角审校（Red-Team Critique）",
        description="以纯只读权限（零写权限）对照 sources/ 原文逐条审校草稿，挑出无据断言、口径冲突与逻辑盲区。",
        category="critique",
        steps=(
            RecipeStep("load_evidence", "核对全部原始依据", "调用 `source_search` 与 `fs_read` 完整读取原始素材与待审校草稿。"),
            RecipeStep("challenge_claims", "逐条质询数据与结论", "检查每条核心数字、日期、归因与风险声明是否有原文支撑，标出过度推断与遗漏风险。"),
            RecipeStep(
                "deliver_critique",
                "输出可执行审校意见",
                "直接在最终回复中按「高风险纠偏 / 证据补强 / 表达优化」输出结构化批注（不改动工作区文件）。",
            ),
        ),
        data_sources=("workspace:sources/", "workspace:drafts/"),
        enabled_capabilities=("files_read", "memory"),
        role_preset="notes",
        thinking_effort="high",
        output_path="",
        completion_criteria="仅使用只读工具完成独立审校并给出逐条可落地修改建议。",
        schedule_kind="",
        schedule_spec="",
        token_budget=40_000,
        builtin=True,
    ),
)

_BUILTIN_BY_ID: dict[str, WorkflowRecipe] = {r.recipe_id: r for r in BUILTIN_WORKFLOW_RECIPES}


def _chmod_private(path: Path) -> None:
    if os.name == "posix":
        with suppress(OSError):
            os.chmod(path, 0o600)


class RecipeCatalog:
    """Thread-safe store merging built-in recipes with custom persisted recipes."""

    def __init__(self, *, workspace_root: Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self._path = self.workspace_root / ".service" / "recipes.json"
        self._lock = threading.RLock()
        self._custom: dict[str, WorkflowRecipe] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.is_file() or self._path.is_symlink():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError):
            return
        if not isinstance(raw, list):
            return
        loaded: dict[str, WorkflowRecipe] = {}
        for item in raw:
            if not isinstance(item, dict):
                continue
            try:
                rec = WorkflowRecipe.from_dict(item, builtin=False)
                if rec.recipe_id not in _BUILTIN_BY_ID:
                    loaded[rec.recipe_id] = rec
            except RecipeError:
                continue
        self._custom = loaded

    def _save_locked(self) -> None:
        if self._path.parent.is_symlink() or self._path.is_symlink():
            raise RecipeError("refusing symlinked recipes storage path")
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        rows = [self._custom[k].to_dict() for k in sorted(self._custom)]
        atomic_json(self._path, rows)
        _chmod_private(self._path)

    def list_recipes(self) -> list[dict[str, Any]]:
        with self._lock:
            custom_list = [self._custom[k].to_dict() for k in sorted(self._custom)]
        return [r.to_dict() for r in BUILTIN_WORKFLOW_RECIPES] + custom_list

    def get_recipe(self, recipe_id: str) -> WorkflowRecipe | None:
        clean = str(recipe_id or "").strip().lower()
        if clean in _BUILTIN_BY_ID:
            return _BUILTIN_BY_ID[clean]
        with self._lock:
            return self._custom.get(clean)

    def upsert_recipe(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_id = str(payload.get("recipe_id") or "").strip().lower()
        if raw_id and raw_id in _BUILTIN_BY_ID:
            raise RecipeError(f"built-in recipe {raw_id!r} is read-only; use a new recipe_id to customize")
        rec = WorkflowRecipe.from_dict(payload, builtin=False)
        with self._lock:
            self._custom[rec.recipe_id] = rec
            self._save_locked()
        return rec.to_dict()

    def delete_recipe(self, recipe_id: str) -> bool:
        clean = str(recipe_id or "").strip().lower()
        if clean in _BUILTIN_BY_ID:
            raise RecipeError(f"built-in recipe {clean!r} cannot be deleted")
        with self._lock:
            if clean not in self._custom:
                return False
            self._custom.pop(clean, None)
            self._save_locked()
            return True


def render_recipe_prompt(
    recipe: WorkflowRecipe,
    *,
    local_date: str,
    evidence_context: str = "",
    extra_input: str = "",
) -> tuple[str, str]:
    """Render a deterministic numbered multi-step execution prompt from a `WorkflowRecipe`."""
    resolved_out = resolve_plan_output_path(recipe.output_path, local_date=local_date)
    lines = [
        f"[WORKFLOW_RECIPE:{recipe.recipe_id}] {recipe.name}",
        f"- 执行日期：{local_date}",
    ]
    if recipe.description:
        lines.append(f"- 配方简介：{recipe.description}")
    if recipe.data_sources:
        lines.append(f"- 关联数据源：{', '.join(recipe.data_sources)}")
    if resolved_out:
        lines.append(f"- 预期交付产物：`{resolved_out}`（请使用 `fs_write` 落盘，自动保留可回滚快照）")
    lines.append("")
    lines.append("### 请严格按以下多步骤流水线顺序执行：")
    for idx, step in enumerate(recipe.steps, start=1):
        step_out = resolve_plan_output_path(step.expected_output, local_date=local_date)
        suffix = f"（产物：`{step_out}`）" if step_out else ""
        appr = " [涉及外部/高危动作须先停靠人工审批]" if step.requires_approval else ""
        lines.append(f"{idx}. **{step.title}**{suffix}{appr}：{step.instruction}")
    if recipe.completion_criteria:
        lines.append("")
        lines.append(f"### 验收标准\n- {recipe.completion_criteria}")
    lines.append(
        "- 诚实溯源要求：所有引用必须指向真实文件并带 `@short_hash`；绝不修改只读 `sources/` 或原始 Obsidian 笔记。"
    )
    if extra_input.strip():
        lines.append("")
        lines.append(f"### 本次补充要求（用户指定）\n{extra_input.strip()}")
    if evidence_context.strip():
        lines.append("")
        lines.append(evidence_context.strip())
    return "\n".join(lines), resolved_out


def run_workflow_recipe(
    runtime: Any,
    recipe_id: str,
    *,
    mission_id: str = "",
    workspace_root: str = "",
    extra_input: str = "",
    wait: bool = False,
    actor: str = "owner",
) -> dict[str, Any]:
    """Execute a built-in or custom Workflow Recipe inside an isolated/selected mission."""
    recipe = runtime.recipes.get_recipe(recipe_id)
    if recipe is None:
        raise RecipeNotFoundError(f"unknown recipe {recipe_id!r}")

    local_date = datetime.now().astimezone().strftime("%Y-%m-%d")
    target_mid = str(mission_id or "").strip()
    created_mission = False
    if not target_mid or target_mid.lower() == "auto":
        allowed_tools: list[str] = []
        if "files_read" in recipe.enabled_capabilities:
            allowed_tools.extend(["fs_read", "fs_list", "source_search", "blob_read"])
        if "files_write" in recipe.enabled_capabilities:
            allowed_tools.extend(["fs_write", "fs_rollback"])
        if "files_delete" in recipe.enabled_capabilities:
            allowed_tools.append("fs_delete")
        if "memory" in recipe.enabled_capabilities:
            allowed_tools.extend(["memory_recall", "memory_save", "memory_propose_preference"])
        if "web" in recipe.enabled_capabilities:
            allowed_tools.extend(["web_fetch", "browser_browse", "browser_interact"])
        if "shell" in recipe.enabled_capabilities:
            allowed_tools.append("safe_shell")
        if "code" in recipe.enabled_capabilities:
            allowed_tools.append("coding_repo")
        if "mcp" in recipe.enabled_capabilities:
            allowed_tools.append("mcp.*")
        mission = runtime.create_mission(
            objective=f"执行配方「{recipe.name}」：{recipe.description or recipe.completion_criteria}",
            title=f"🧩 {recipe.name} ({local_date})",
            workspace_root=workspace_root.strip(),
            constraints=MissionConstraints(
                allowed_tools=tuple(dict.fromkeys(allowed_tools)),
                max_tokens_per_session=recipe.token_budget,
            ),
            actor=actor,
        )
        target_mid = mission.mission_id
        created_mission = True
    else:
        mission = runtime.missions.get_mission(target_mid)
        if mission is None:
            raise RecipeNotFoundError(f"unknown mission {target_mid!r}")

    evidence_ctx = ""
    if recipe.data_sources:
        with suppress(Exception):
            evidence_ctx = harvest_proactive_evidence(
                runtime,
                mission=mission,
                data_sources=recipe.data_sources,
                local_date=local_date,
            )

    prompt, resolved_out = render_recipe_prompt(
        recipe,
        local_date=local_date,
        evidence_context=evidence_ctx,
        extra_input=extra_input,
    )
    chat_res = runtime.run_chat(
        target_mid,
        message=prompt,
        user_text=f"运行配方：{recipe.name}" + (f"（{extra_input.strip()[:80]}）" if extra_input.strip() else ""),
        enabled_capabilities=list(recipe.enabled_capabilities),
        thinking_effort=recipe.thinking_effort,
        role_preset=recipe.role_preset,
        wait=wait,
        actor=f"recipe:{recipe.recipe_id}",
    )
    if wait and isinstance(chat_res, dict) and not chat_res.get("error"):
        res_obj = chat_res.get("result") if isinstance(chat_res.get("result"), dict) else chat_res
        delivery_obj = chat_res.get("delivery") if isinstance(chat_res.get("delivery"), dict) else {}
        run_status = str(res_obj.get("status") or "").upper()
        delivery_grade = str(delivery_obj.get("grade") or "").upper()
        is_verified_run = run_status in {"COMPLETED", "VERIFIED", "OK"} and delivery_grade not in {
            "FAILED",
            "UNVERIFIED",
            "BLOCKED",
        }
        if is_verified_run:
            from daedalus.domain.canonical import digest_of

            summary_text = str(
                res_obj.get("answer")
                or chat_res.get("final_answer")
                or chat_res.get("summary")
                or recipe.name
            )[:600]
            artifacts = list(res_obj.get("artifacts_written") or [])
            with suppress(Exception):
                RecipeBaselineLedger(runtime.store).record_verified(
                    recipe.recipe_id,
                    mission_id=target_mid,
                    output_digest=digest_of(
                        {"recipe_id": recipe.recipe_id, "summary": summary_text, "artifacts": artifacts}
                    ),
                    summary=summary_text,
                    period_key=local_date,
                )
    return {
        "recipe": recipe.to_dict(),
        "mission_id": target_mid,
        "created_mission": created_mission,
        "resolved_output_path": resolved_out,
        "chat": chat_res,
    }


def bind_recipe_to_trigger(
    runtime: Any,
    recipe_id: str,
    *,
    mission_id: str = "auto",
    kind: TriggerKind | None = None,
    schedule_or_pattern: str = "",
    max_fires_per_day: int = 8,
    timezone: str = "",
    require_secret: bool = False,
    actor: str = "owner",
) -> dict[str, Any]:
    """Convert any WorkflowRecipe into a scheduled Cron/Interval or signed Webhook trigger."""
    recipe = runtime.recipes.get_recipe(recipe_id)
    if recipe is None:
        raise RecipeNotFoundError(f"unknown recipe {recipe_id!r}")
    eff_kind = kind or (TriggerKind(recipe.schedule_kind) if recipe.schedule_kind else TriggerKind.CRON)
    eff_spec = schedule_or_pattern.strip() or recipe.schedule_spec or ("0 17 * * 5" if eff_kind is TriggerKind.CRON else f"recipe_{recipe.recipe_id}")
    step_goal = " → ".join(f"{i + 1}.{s.title}" for i, s in enumerate(recipe.steps))
    goal_text = f"{recipe.description or recipe.name}（步骤：{step_goal}）"[:600]
    described = runtime.create_trigger(
        mission_id=mission_id or "auto",
        kind=eff_kind,
        schedule_or_pattern=eff_spec,
        max_fires_per_day=max_fires_per_day,
        actor=actor,
        template_id=f"recipe:{recipe.recipe_id}"[:48],
        name=recipe.name,
        timezone=timezone,
        task_goal=goal_text,
        data_sources=list(recipe.data_sources),
        output_path=recipe.output_path,
        completion_criteria=recipe.completion_criteria,
        token_budget=recipe.token_budget,
    )
    out: dict[str, Any] = {
        "recipe_id": recipe.recipe_id,
        "trigger": dict(described),
        "daemon_running": runtime.triggers.is_running,
    }
    if str(described.get("kind") or "") == TriggerKind.WEBHOOK.value:
        tid = str(described.get("trigger_id") or "")
        out["trigger"]["webhook_path"] = f"/api/dots/triggers/{tid}/webhook"
        if require_secret and tid:
            out["webhook_secret"] = runtime.set_webhook_secret(tid)
            out["trigger"]["webhook_secret_configured"] = True
        else:
            out["trigger"]["webhook_secret_configured"] = runtime.has_webhook_secret(tid)
    return out


# ---------------------------------------------------------- Obsidian stale-citation incremental sync
def build_stale_citation_sync_plan(
    runtime: Any,
    mission_id: str,
    *,
    draft_path: str,
    source_path: str,
    heading: str = "",
    expected_hash: str = "",
) -> dict[str, Any]:
    """Deterministically compute old-vs-new Obsidian diff and surgical sync instructions."""
    clean_draft = normalize_path(str(draft_path or "").strip())
    if not clean_draft:
        raise RecipeError("draft_path must be non-empty")
    if clean_draft.startswith("sources/"):
        raise RecipeError("refusing to sync/write inside read-only sources/ directory")

    draft_info = runtime.read_workspace_file(mission_id, clean_draft)
    if draft_info.get("binary"):
        raise RecipeError(f"draft {clean_draft!r} is binary and cannot be revised")
    draft_text = str(draft_info.get("content") or "")

    snip = runtime.get_source_snippet(
        mission_id,
        source_path,
        heading=heading,
        expected_hash=expected_hash,
    )
    old_hash = str(snip.get("expected_hash") or expected_hash).strip().lstrip("@").lower()
    new_hash = str(snip.get("short_hash") or "").strip().lower()
    norm_source = str(snip.get("path") or source_path).strip()
    matched_heading = str(snip.get("heading") or heading).strip()
    old_snippet = str(snip.get("historical_snippet") or "")
    new_snippet = str(snip.get("snippet") or "")
    version_changed = bool(snip.get("version_changed", False))

    diff_lines: list[str] = []
    if old_snippet and new_snippet:
        diff_lines = list(
            difflib.unified_diff(
                old_snippet.splitlines(),
                new_snippet.splitlines(),
                fromfile=f"{norm_source} (@{old_hash})",
                tofile=f"{norm_source} (@{new_hash})",
                lineterm="",
                n=2,
            )
        )
    diff_preview = "\n".join(diff_lines[:80])

    # Locate lines inside the draft that reference this source/hash so the revision stays strictly local.
    matched_lines: list[int] = []
    for idx, line in enumerate(draft_text.splitlines(), start=1):
        if norm_source in line or (old_hash and f"@{old_hash}" in line.lower()):
            matched_lines.append(idx)

    cite_target = f"{norm_source}#{matched_heading}" if matched_heading else norm_source
    new_cite = f"[来源: {cite_target} @{new_hash}]"
    prompt_parts = [
        f"[OBSIDIAN_STALE_CITATION_SYNC] 请对草稿 `{clean_draft}` 执行**最小化增量同步修订**：",
        f"- 变动源文件：`{norm_source}`" + (f"（小节：`#{matched_heading}`）" if matched_heading else ""),
        f"- 版本变更：`@{old_hash or '旧版本'}` → `@{new_hash}`（version_changed={version_changed}）",
        f"- 建议更新后的标准引用标签：`{new_cite}`",
    ]
    if matched_lines:
        prompt_parts.append(f"- 草稿中涉及该引用的行号：{', '.join(f'L{n}' for n in matched_lines[:20])}")
    prompt_parts.extend(
        [
            "",
            "### 严格修订规则（增量修改，保留其余章节不动）",
            f"1. 先调用 `fs_read(path={clean_draft!r})` 读取完整草稿原文。",
            "2. **只修订受本次源文档变化直接影响的句子、数字、阈值或结论**，完整保留草稿中未受影响的所有其他段落与格式。",
            f"3. 将对应的过期引用标签更新为 `{new_cite}`。",
            f"4. 调用 `fs_write(path={clean_draft!r}, content=...)` 保存修订后的完整草稿（系统会自动保存可一键回滚的持久化快照）。",
            "5. 绝不修改 `sources/` 或原始 Obsidian 笔记；最后简明列出改前 vs 改后的具体变更要点。",
        ]
    )
    if diff_preview:
        prompt_parts.extend(["", "### 源文档归档旧版 vs 当前新版差异（Unified Diff）", "```diff", diff_preview, "```"])
    elif new_snippet:
        prompt_parts.extend(["", f"### 源文档当前最新内容（@{new_hash}）", "```markdown", new_snippet[:3000], "```"])

    return {
        "mission_id": mission_id,
        "draft_path": clean_draft,
        "source_path": norm_source,
        "heading": matched_heading,
        "old_hash": old_hash,
        "new_hash": new_hash,
        "version_changed": version_changed,
        "historical_version_available": bool(snip.get("historical_version_available", False)),
        "matched_lines": matched_lines[:30],
        "diff_preview": diff_preview,
        "prompt": "\n".join(prompt_parts),
    }


def execute_stale_citation_sync(
    runtime: Any,
    mission_id: str,
    *,
    draft_path: str,
    source_path: str,
    heading: str = "",
    expected_hash: str = "",
    wait: bool = False,
    actor: str = "owner",
) -> dict[str, Any]:
    """Compute Obsidian stale-citation diff and launch a surgical, reversible revision turn."""
    plan = build_stale_citation_sync_plan(
        runtime,
        mission_id,
        draft_path=draft_path,
        source_path=source_path,
        heading=heading,
        expected_hash=expected_hash,
    )
    chat_res = runtime.run_chat(
        mission_id,
        message=plan["prompt"],
        user_text=f"按最新笔记 `{plan['source_path']}`（@{plan['new_hash']}）局部同步草稿 `{plan['draft_path']}`",
        enabled_capabilities=["files_read", "files_write", "memory"],
        thinking_effort="medium",
        role_preset="notes",
        wait=wait,
        actor=f"obsidian_sync:{actor}",
    )
    return {
        **{k: v for k, v in plan.items() if k != "prompt"},
        "chat": chat_res,
    }


# ---------------------------------------------------------------------------
# P2-REQ-10 / Spec v2 Appendix A.9: Trace alchemy, baseline ledger & zero-secret capsule
# ---------------------------------------------------------------------------

CAPSULE_SCHEMA_VERSION = "1.0"
CAPSULE_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {"schema_version", "capsule_id", "exported_at", "recipe", "metadata", "sha256_digest"}
)
CAPSULE_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "standing_grants",
        "implicit_grants",
        "secrets",
        "credentials",
        "tokens",
        "api_key",
        "auto_approve_external_writes",
        "device_tokens",
    }
)


def extract_recipe_from_trace(
    store: Any,
    mission_id: str,
    *,
    name: str = "",
    recipe_id: str = "",
) -> dict[str, Any]:
    """Distill a draft WorkflowRecipe from recorded mission/session/outbox events, flagging tainted traces."""
    import re

    from daedalus.domain.ids import new_id
    from daedalus.infrastructure.redact import redact_text

    clean_mid = str(mission_id or "").strip()
    seen_event_ids: set[str] = set()
    events: list[Any] = []
    tainted_source = False
    observed_tools: list[str] = []

    def _add_events(evs: Any) -> None:
        for ev in evs:
            eid = str(getattr(ev, "event_id", "") or id(ev))
            if eid not in seen_event_ids:
                seen_event_ids.add(eid)
                events.append(ev)

    if clean_mid:
        import sqlite3

        _add_events(store.events_for(f"mission:{clean_mid}"))
        _add_events(store.events_for(f"dots_timeline:{clean_mid}"))
        session_ids: list[str] = []
        try:
            s_rows = store.connection.execute(
                "SELECT session_id, tainted FROM sessions WHERE mission_id = ? "
                "ORDER BY started_at ASC, updated_at ASC, session_id ASC",
                (clean_mid,),
            ).fetchall()
        except sqlite3.OperationalError as err:
            if "no such table" not in str(err).lower():
                raise
            s_rows = []
        for s_row in s_rows:
            sid = str(s_row[0] or "").strip()
            if s_row[1]:
                tainted_source = True
            if sid:
                session_ids.append(sid)
                _add_events(store.events_for(f"session:{sid}"))

        try:
            o_rows = store.connection.execute(
                "SELECT outbox_id, tool_name, tainted_context FROM tool_outbox WHERE mission_id = ? ORDER BY created_at ASC",
                (clean_mid,),
            ).fetchall()
        except sqlite3.OperationalError as err:
            if "no such table" not in str(err).lower():
                raise
            o_rows = []
        for o_row in o_rows:
            oid = str(o_row[0] or "").strip()
            otool = str(o_row[1] or "").strip()
            if o_row[2]:
                tainted_source = True
            if otool and otool not in observed_tools:
                observed_tools.append(otool)
            if oid:
                _add_events(store.events_for(f"outbox:{oid}"))

        # Also scan events tied via execution_id (mission_id or session_ids)
        exec_ids = [clean_mid, *session_ids]
        placeholders = ",".join("?" for _ in exec_ids)
        try:
            e_rows = store.connection.execute(
                f"SELECT event_id, event_type, payload FROM events WHERE execution_id IN ({placeholders}) ORDER BY rowid ASC",
                exec_ids,
            ).fetchall()
        except sqlite3.OperationalError as err:
            if "no such table" not in str(err).lower():
                raise
            e_rows = []
        for e_row in e_rows:
            eid = str(e_row[0] or "")
            if eid in seen_event_ids:
                continue
            seen_event_ids.add(eid)
            try:
                pl = json.loads(str(e_row[2] or "{}"))
            except ValueError:
                pl = {}
            events.append(type("_Ev", (), {"event_id": eid, "event_type": str(e_row[1] or ""), "payload": pl})())

    for ev in events:
        ev_type = str(getattr(ev, "event_type", "") or "")
        payload = ev.payload if isinstance(getattr(ev, "payload", None), dict) else {}
        kind = str(payload.get("kind") or "")
        stream_evt = str(payload.get("stream_event_type") or "")
        nested_data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        if (
            payload.get("tainted")
            or payload.get("tainted_context")
            or payload.get("session_tainted")
            or nested_data.get("tainted")
            or nested_data.get("tainted_context")
            or nested_data.get("session_tainted")
            or "taint" in ev_type.lower()
            or "taint" in kind.lower()
            or "taint" in stream_evt.lower()
        ):
            tainted_source = True
        is_tool_event = (
            ev_type in {"ToolActionIntentRecorded", "ToolActionExecuted", "ToolCalled", "tool_called", "tool_call_completed"}
            or stream_evt in {"tool_call", "tool_called", "tool_result", "tool_call_completed", "approved_tool_executed", "approval_parked"}
        )
        if is_tool_event:
            tname = str(payload.get("tool_name") or nested_data.get("tool_name") or "").strip()
            if tname and tname not in observed_tools:
                observed_tools.append(tname)
            raw_calls = payload.get("tool_calls") or nested_data.get("tool_calls")
            if isinstance(raw_calls, list):
                for item in raw_calls:
                    if isinstance(item, dict):
                        ct = str(item.get("tool_name") or "").strip()
                        if ct and ct not in observed_tools:
                            observed_tools.append(ct)

    rid = str(recipe_id or "").strip().lower() or f"trace-{re.sub(r'[^a-z0-9_-]', '', clean_mid.lower())[:24] or new_id('rcp').lower()}"
    rname = redact_text(str(name or f"Trace Recipe ({clean_mid[:16]})"))[:100]
    steps = [
        {
            "step_id": f"step_{idx + 1}",
            "title": redact_text(f"调用 {tool}"),
            "instruction": redact_text(f"执行已观测工具 {tool} 并核验结果"),
            "tool_hint": tool,
        }
        for idx, tool in enumerate(observed_tools[:12])
    ] or [
        {
            "step_id": "step_1",
            "title": "复盘并整理结果",
            "instruction": "依据任务轨迹整理可复用步骤草案",
            "tool_hint": "",
        }
    ]
    recipe_dict: dict[str, Any] = {
        "recipe_id": rid,
        "name": rname,
        "description": redact_text(f"从任务 {clean_mid} 轨迹炼金生成的草案配方"),
        "category": "custom",
        "enabled_capabilities": ["files_read", "memory"],
        "thinking_effort": "medium",
        "role_preset": "general",
        "schedule_kind": "",
        "schedule_spec": "",
        "data_sources": [],
        "steps": steps,
        "completion_criteria": "人工复核后执行并验证",
        "output_path": "drafts/trace-recipe-output.md",
        "token_budget": 8000,
        "builtin": False,
        "draft": True,
        "tainted_source": tainted_source,
    }
    return {
        "recipe": recipe_dict,
        "draft": True,
        "tainted_source": tainted_source,
        "taint_warning": "该配方源自包含不可信外部数据的任务轨迹，禁止静默晋升为特权自动配方" if tainted_source else "",
        "source_mission_id": clean_mid,
        "event_count": len(events),
    }


class RecipeBaselineLedger:
    """SQLite `harness_meta` persistence for cross-period `recipe:last_verified` baselines."""

    def __init__(self, store: Any) -> None:
        self.store = store

    def get_last_verified(self, recipe_id: str) -> dict[str, Any] | None:
        key = f"recipe:last_verified:{str(recipe_id).strip()}"
        row = self.store.connection.execute(
            "SELECT value FROM harness_meta WHERE key = ?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(str(row[0] or ""))
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    def compare_with_baseline(self, recipe_id: str, *, output_digest: str, summary: str) -> dict[str, Any]:
        prev = self.get_last_verified(recipe_id)
        if prev is None:
            return {"changed": True, "previous": None, "delta_summary": "首次建立核验基线"}
        changed = str(prev.get("output_digest") or "") != str(output_digest or "")
        prev_short = str(prev.get("output_digest") or "")[:10]
        cur_short = str(output_digest or "")[:10]
        delta = "产物摘要与上期基线一致" if not changed else f"产物摘要已变化（上期 {prev_short} → 本期 {cur_short}）"
        return {"changed": changed, "previous": prev, "delta_summary": delta}

    def record_verified(
        self,
        recipe_id: str,
        *,
        mission_id: str,
        output_digest: str,
        summary: str,
        period_key: str = "",
    ) -> dict[str, Any]:
        from daedalus.domain.ids import utc_now
        from daedalus.infrastructure.redact import redact_text

        clean_rid = str(recipe_id or "").strip()
        safe_summary = redact_text(str(summary or ""))[:600]
        comp = self.compare_with_baseline(clean_rid, output_digest=output_digest, summary=safe_summary)
        now = utc_now()
        prev_summary = (
            {k: v for k, v in comp["previous"].items() if k != "previous"}
            if isinstance(comp["previous"], dict)
            else None
        )
        record: dict[str, Any] = {
            "recipe_id": clean_rid,
            "mission_id": str(mission_id or ""),
            "output_digest": str(output_digest or ""),
            "summary": safe_summary,
            "period_key": str(period_key or ""),
            "verified_at": now,
            "previous": prev_summary,
            "changed": bool(comp["changed"]),
            "delta_summary": comp["delta_summary"],
        }
        encoded = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self.store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO harness_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (f"recipe:last_verified:{clean_rid}", encoded),
            )
            connection.execute(
                """
                INSERT INTO harness_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                ("recipe:last_verified", encoded),
            )
        return record


def _scan_forbidden_capsule_keys(obj: Any) -> str | None:
    from daedalus.infrastructure.redact import is_secret_key

    pending = [obj]
    while pending:
        cur = pending.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                sk = str(k).strip()
                if sk.lower() in CAPSULE_FORBIDDEN_KEYS or is_secret_key(sk):
                    return sk
                pending.append(v)
        elif isinstance(cur, (list, tuple)):
            pending.extend(cur)
    return None


def _strip_capsule_value(raw: Any) -> Any:
    """Recursively strip forbidden/secret keys, redact secrets, and scrub local privacy paths."""
    import re

    from daedalus.infrastructure.redact import is_secret_key, redact_text

    def _clean(val: Any) -> Any:
        if isinstance(val, dict):
            return {
                str(k): _clean(v)
                for k, v in val.items()
                if str(k).strip().lower() not in CAPSULE_FORBIDDEN_KEYS and not is_secret_key(str(k))
            }
        if isinstance(val, (list, tuple)):
            return [_clean(x) for x in val]
        if isinstance(val, str):
            s = redact_text(val)
            # Strip absolute POSIX / Windows user & private paths for capsule portability & privacy.
            s = re.sub(r"/(?:Users|home|root|private/var|var/folders|var|tmp|etc|opt|srv)/[^\s\"'<>]+", "<HOME>", s)
            s = re.sub(r"~/[^\s\"'<>]+", "<HOME>", s)
            s = re.sub(r"[A-Za-z]:[\\/](?:Users|Documents and Settings|Windows|ProgramData|Temp)[\\/][^\s\"'<>]+", "<HOME>", s, flags=re.IGNORECASE)
            s = re.sub(r"[A-Za-z]:\\[^\s\"'<>]+", "<HOME>", s)
            return s
        return val

    return _clean(raw)


def _strip_capsule_recipe_dict(raw: dict[str, Any]) -> dict[str, Any]:
    cleaned = _strip_capsule_value(raw)
    if isinstance(cleaned, dict):
        cleaned["schedule_kind"] = ""
        cleaned["schedule_spec"] = ""
        cleaned["builtin"] = False
        cleaned.pop("schedule_default", None)
        cleaned.pop("built_in", None)
    return cleaned if isinstance(cleaned, dict) else {}


def _capsule_digest_payload(capsule: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": capsule["schema_version"],
        "capsule_id": capsule["capsule_id"],
        "exported_at": capsule["exported_at"],
        "recipe": capsule["recipe"],
        "metadata": capsule["metadata"],
    }


def export_recipe_capsule(
    recipe: Any,
    *,
    extra_secrets: Any = (),
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Export a zero-secret, digest-bound recipe capsule (`schema_version == '1.0'`)."""
    from daedalus.domain.canonical import digest_of
    from daedalus.domain.ids import new_id, utc_now
    from daedalus.security.outbound import SecretInPayload, assert_outbound_clean

    raw_dict = recipe.to_dict() if hasattr(recipe, "to_dict") else dict(recipe)
    raw_meta = dict(metadata or {})
    secret_values = [str(s) for s in (extra_secrets or ()) if s and len(str(s).strip()) >= 6]
    # Fail-closed check: refuse exporting if any explicit secret value appears inside recipe or metadata fields.
    serialized_raw = json.dumps({"recipe": raw_dict, "metadata": raw_meta}, ensure_ascii=False)
    for sec in secret_values:
        if sec in serialized_raw:
            raise RecipeError("capsule export refused: secret value detected in recipe")

    clean_recipe = _strip_capsule_recipe_dict(raw_dict)
    cleaned_meta_val = _strip_capsule_value(raw_meta)
    clean_meta = cleaned_meta_val if isinstance(cleaned_meta_val, dict) else {}
    bad_key = _scan_forbidden_capsule_keys(clean_recipe) or _scan_forbidden_capsule_keys(clean_meta)
    if bad_key:
        raise RecipeError(f"capsule export refused: forbidden key {bad_key!r}")

    capsule_base: dict[str, Any] = {
        "schema_version": CAPSULE_SCHEMA_VERSION,
        "capsule_id": new_id("cap"),
        "exported_at": utc_now(),
        "recipe": clean_recipe,
        "metadata": clean_meta,
    }
    try:
        assert_outbound_clean(json.dumps(capsule_base, ensure_ascii=False), where="recipe_capsule_export")
    except SecretInPayload as err:
        raise RecipeError(f"capsule export refused: {err}") from err
    capsule_base["sha256_digest"] = digest_of(_capsule_digest_payload(capsule_base))
    return capsule_base


def import_recipe_capsule(capsule: Any, *, catalog: RecipeCatalog | None = None) -> WorkflowRecipe:
    """Validate and import a zero-secret recipe capsule; always imported unscheduled."""
    from daedalus.domain.canonical import digest_of
    from daedalus.security.outbound import SecretInPayload, assert_outbound_clean

    if not isinstance(capsule, dict):
        raise RecipeError("capsule must be a JSON object")
    extra_keys = set(capsule.keys()) - CAPSULE_ALLOWED_TOP_KEYS
    if extra_keys:
        raise RecipeError(f"capsule contains disallowed top-level keys: {sorted(extra_keys)}")
    missing_keys = CAPSULE_ALLOWED_TOP_KEYS - set(capsule.keys())
    if missing_keys:
        raise RecipeError(f"capsule missing required keys: {sorted(missing_keys)}")
    if str(capsule["schema_version"]) != CAPSULE_SCHEMA_VERSION:
        raise RecipeError(f"unsupported capsule schema_version: {capsule['schema_version']!r}")
    bad_key = _scan_forbidden_capsule_keys(capsule)
    if bad_key:
        raise RecipeError(f"capsule rejected: forbidden key {bad_key!r}")
    expected_digest = digest_of(_capsule_digest_payload(capsule))
    if str(capsule.get("sha256_digest") or "") != expected_digest:
        raise RecipeError("capsule sha256_digest mismatch")
    try:
        assert_outbound_clean(json.dumps(capsule, ensure_ascii=False), where="recipe_capsule_import")
    except SecretInPayload as err:
        raise RecipeError(f"capsule rejected: {err}") from err

    raw_recipe = dict(capsule["recipe"]) if isinstance(capsule.get("recipe"), dict) else {}
    raw_recipe["schedule_kind"] = ""
    raw_recipe["schedule_spec"] = ""
    raw_recipe["builtin"] = False
    raw_recipe.pop("schedule_default", None)
    raw_recipe.pop("built_in", None)
    wf = WorkflowRecipe.from_dict(raw_recipe, builtin=False)
    if catalog is not None:
        catalog.upsert_recipe(wf.to_dict())
    return wf
