# ruff: noqa: RUF001
"""Model endpoint configuration, connectivity probing, and managed service control routes."""

from __future__ import annotations

import re
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from daedalus.service._pydantic_compat import dump_model

from daedalus.application import model_settings
from daedalus.application.observability import get_logger
from daedalus.application.replay import run_repo_path
from daedalus.errors import DaedalusError
from daedalus.model.base import Message
from daedalus.security.secrets import SecretBroker

logger = get_logger("service")

_FORBIDDEN_MODEL_ENV_RE = re.compile(
    r"^(?:AWS_|GITHUB_|GITLAB_|GH_|SSH_|GPG_|PG|DATABASE_|DB_|NPM_|PYPI_|DOCKER_|"
    r"KUBE|AZURE_CLIENT_|AZURE_TENANT_|GCP_|GOOGLE_APPLICATION_CREDENTIALS|"
    r"SLACK_|STRIPE_|TWILIO_|SENDGRID_|DAEDALUS_OWNER_|DAEDALUS_WEBHOOK_|DAEDALUS_ACCESS_)"
    r"|(?:_SECRET(?:_KEY)?|_PASSWORD|_PASSWD|_PRIVATE_KEY|_ACCESS_KEY|_SESSION_KEY)$",
    re.IGNORECASE,
)
_SAFE_MODEL_KEY_ENV_RE = re.compile(
    r"^(?:DAEDALUS_MODEL_|OPENAI_|ANTHROPIC_|GEMINI_|GOOGLE_AI_|DEEPSEEK_|DASHSCOPE_|"
    r"QWEN_|ZHIPU_|GLM_|MINIMAX_|MOONSHOT_|KIMI_|OPENROUTER_|SILICONFLOW_|GROQ_|XAI_|"
    r"OLLAMA_|VLLM_|LMSTUDIO_|MISTRAL_|TOGETHER_|COHERE_|FIREWORKS_|PERPLEXITY_|ARK_|"
    r"VOLC_|VOLCENGINE_|HUNYUAN_|BAICHUAN_|STEPFUN_|YI_|AZURE_OPENAI_|BEDROCK_)"
    r"[A-Z0-9_]*_(?:API_)?(?:KEY|TOKEN)$"
    r"|^[A-Z0-9_]+_LLM_API_KEY$"
)


class ModelOverrideRequest(BaseModel):
    """A console connection; optional persistence uses the OS keychain exclusively."""

    base_url: str = Field(min_length=1)
    model: str = Field(min_length=1)
    api_key: str = ""
    timeout_sec: int = 120
    #: Empty redirects every role; otherwise only that one.
    role: str = ""
    #: Required for a non-loopback endpoint, because that sends repository contents off the
    #: machine on every call.
    acknowledge_remote: bool = False
    api_format: str = ""
    provider: str = "custom"
    api_key_env: str = ""
    request_options: dict[str, Any] = Field(default_factory=dict)
    reuse_existing_key: bool = False
    persist: bool = False


class ModelTestRequest(BaseModel):
    """One real call to prove an endpoint answers before it is relied on."""

    base_url: str = Field(min_length=1)
    model: str = ""
    api_key: str = ""
    timeout_sec: int = 120
    api_format: str = ""
    provider: str = "custom"
    api_key_env: str = ""
    request_options: dict[str, Any] = Field(default_factory=dict)
    role: str = ""
    acknowledge_remote: bool = False
    reuse_existing_key: bool = False


class ModelImportRequest(BaseModel):
    content: str
    format: str = "auto"
    acknowledge_remote: bool = False
    persist: bool = False


class ServiceControlRequest(BaseModel):
    action: str
    note: str = Field(default="", max_length=2000)


class RecoveryReviewRequest(BaseModel):
    reviewed_by: str = Field(min_length=1, max_length=128)
    checkpoint_digest: str = Field(min_length=1, max_length=128)
    note: str = Field(default="", max_length=2000)
    signature: str = ""


def model_router(state: Any) -> APIRouter:
    """Routes for managed service control, recovery review, and live model connections."""
    router = APIRouter()

    def _run_or_404(run_id: str) -> dict[str, Any]:
        run = state.store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"unknown run {run_id}")
        return run

    def model_report() -> dict[str, Any]:
        with state.model_config_lock:
            result = model_settings.report(
                state.settings, state.model_override, state.model_overrides
            )
            result["credential_store"] = state.saved_models.describe()
            result["task_inference_policy"] = (
                "Short structured actions use bounded JSON on supported endpoints; "
                "explicit thinking/effort settings are preserved; saved connections are unchanged."
            )
            return result

    def _validate_api_key_env(api_key_env: str) -> None:
        clean_env = api_key_env.strip()
        if not clean_env:
            return
        try:
            owner_envs = {o.secret_env for o in state.identity.list_owners() if o.secret_env}
        except Exception:  # noqa: BLE001
            owner_envs = set()
        if clean_env in owner_envs:
            raise model_settings.ModelOverrideRejected(
                f"拒绝将系统审批凭据环境变量 {clean_env} 用作模型 API Key"
            )
        configured_envs = {
            p.api_key_env for p in state.settings.providers.values() if p.api_key_env
        }
        with state.model_config_lock:
            if state.model_override and state.model_override.api_key_env:
                configured_envs.add(state.model_override.api_key_env)
            for ov in state.model_overrides.values():
                if ov.api_key_env:
                    configured_envs.add(ov.api_key_env)
        if clean_env in configured_envs:
            return
        if _FORBIDDEN_MODEL_ENV_RE.search(clean_env) or not _SAFE_MODEL_KEY_ENV_RE.match(
            clean_env
        ):
            raise model_settings.ModelOverrideRejected(
                f"为防止主机环境变量外泄，拒绝使用非模型专用密钥变量名 {clean_env!r}；"
                "请使用标准模型变量名（如 OPENAI_API_KEY / DEEPSEEK_API_KEY）或直接填写 API Key。"
            )

    def make_candidate(
        request: ModelOverrideRequest | ModelTestRequest,
        *,
        probe: bool = False,
        require_model: bool = True,
    ):
        _validate_api_key_env(request.api_key_env)
        ack_remote = (
            request.acknowledge_remote
            if (not probe or bool(request.api_key_env.strip()))
            else True
        )
        candidate = model_settings.build(
            base_url=request.base_url,
            model=request.model or ("model-list" if not require_model else ""),
            api_key=request.api_key,
            timeout_sec=min(request.timeout_sec, 120) if probe else request.timeout_sec,
            role=request.role,
            acknowledged_remote=ack_remote,
            api_format=request.api_format,
            provider=request.provider,
            api_key_env=request.api_key_env,
            request_options=request.request_options,
        )
        with state.model_config_lock:
            existing = (
                state.model_overrides.get(request.role)
                or state.model_override
                or (
                    state.model_overrides.get(state.settings.default_role)
                    if not request.role
                    else None
                )
                or (state.model_overrides.get("coder") if not request.role else None)
            )
            if (
                request.reuse_existing_key
                and not candidate.api_key
                and not candidate.api_key_env
                and existing
                and existing.base_url == candidate.base_url
                and existing.api_format == candidate.api_format
                and (
                    existing.applies_to(request.role or state.settings.default_role)
                    or (not request.role and existing.role == "coder")
                )
            ):
                key = (
                    state.saved_models.resolve(existing)
                    if existing.credential_ref
                    else existing.api_key
                )
                candidate = replace(candidate, api_key=key, api_key_env=existing.api_key_env)
            elif (
                request.reuse_existing_key
                and not candidate.api_key
                and not candidate.api_key_env
            ):
                base_cfg = state.settings.providers.get(
                    request.role or state.settings.default_role
                ) or state.settings.providers.get("coder")
                if (
                    base_cfg is not None
                    and base_cfg.base_url.rstrip("/") == candidate.base_url.rstrip("/")
                    and base_cfg.api_format == candidate.api_format
                    and base_cfg.api_key_env
                ):
                    candidate = replace(candidate, api_key_env=base_cfg.api_key_env)
        return candidate

    def candidate_client(candidate):
        from daedalus.model.multi_provider import build_client

        def resolve():
            if candidate.api_key or not candidate.api_key_env:
                return candidate.api_key
            broker = SecretBroker(fallback_env_names=())
            return broker.redeem(broker.request("model.api_key", scope=candidate.api_key_env))

        return state.observed_client(
            build_client(
                candidate.as_provider(), name="console-model-test", api_key_resolver=resolve
            ),
            "probe",
        )

    def apply_candidates(candidates: dict[str, Any], *, persist: bool = False) -> None:
        for value in candidates.values():
            _validate_api_key_env(value.api_key_env)
        with state.model_config_lock:
            known = {"planner", "coder", "reviewer", *state.settings.providers}
            if any(role and role not in known for role in candidates):
                raise model_settings.ModelOverrideRejected(
                    "角色需要是 planner、coder、reviewer 或配置中已存在的角色"
                )
            if persist:
                candidates = state.saved_models.save(candidates)
            if "" in candidates:
                state.model_override = candidates[""]
                state.model_overrides.clear()
            state.model_overrides.update(
                {role: value for role, value in candidates.items() if role}
            )

    @router.get("/api/service")
    def service_status() -> dict[str, Any]:
        from daedalus.service.control import managed_control

        return {
            **state.lifecycle.describe(state.dispatcher.busy_runs()),
            "control": managed_control(state.settings),
            "busy_runs": state.dispatcher.busy_runs(),
        }

    @router.post("/api/service/control", status_code=202)
    def control_service(request: Request, command: ServiceControlRequest) -> dict[str, Any]:
        # Custom header prevents cross-origin HTML forms from stopping a local service.
        if request.headers.get("x-daedalus-control") != "1":
            raise HTTPException(status_code=403, detail="服务控制需要来自工作台的明确操作")
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            raise HTTPException(status_code=403, detail="不接受来自其他站点的服务控制")
        from daedalus.service.control import managed_control, request_control

        if not managed_control(state.settings)["managed"]:
            raise HTTPException(
                status_code=409,
                detail="当前是旧启动方式，请先在终端运行 daedalus 开启托管服务",
            )
        if command.action not in {"stop", "restart"}:
            raise HTTPException(status_code=422, detail="只支持停止或重启")
        state.lifecycle.stopping(
            command.note or ("用户重启服务" if command.action == "restart" else "用户关闭服务")
        )
        state.dispatcher.request_stop()
        return request_control(state.settings, command.action, command.note)

    @router.get("/api/runs/{run_id}/recovery")
    def recovery_checkpoint(run_id: str) -> dict[str, Any]:
        from daedalus.application.service_lifecycle import checkpoint

        _run_or_404(run_id)
        return {**checkpoint(state.store, run_id), "busy": run_id in state.dispatcher.busy_runs()}

    @router.post("/api/runs/{run_id}/recovery-review")
    def review_recovery(run_id: str, request: RecoveryReviewRequest) -> dict[str, Any]:
        from daedalus.application.service_lifecycle import review_checkpoint
        from daedalus.infrastructure.repository_lock import repository_lock

        _run_or_404(run_id)
        if run_id in state.dispatcher.busy_runs():
            raise HTTPException(status_code=409, detail="任务仍在执行或排队，请等待它停止")
        repo = run_repo_path(state.store, run_id)
        if not repo:
            raise HTTPException(status_code=409, detail="任务未记录原仓库")
        with repository_lock(Path(repo)):
            return review_checkpoint(
                state.store, run_id, identity=state.identity, **dump_model(request)
            )

    @router.get("/api/model/catalog")
    def model_catalog() -> Any:
        from daedalus.model.catalog import catalog

        return catalog()

    @router.get("/api/model/template")
    def model_template() -> dict[str, Any]:
        return {
            "version": 1,
            "roles": {
                role: {
                    "provider": "deepseek",
                    "api_format": "openai_chat",
                    "base_url": "https://api.deepseek.com",
                    "model": "填写你的模型ID",
                    "api_key_env": "DEEPSEEK_API_KEY",
                }
                for role in ("planner", "coder", "reviewer")
            },
        }

    @router.get("/api/model/export")
    def export_models() -> dict[str, Any]:
        from daedalus.application.model_profiles import export

        return export(state.settings, state.model_override, state.model_overrides)

    @router.get("/api/model")
    def get_model() -> dict[str, Any]:
        return model_report()

    @router.post("/api/model")
    def set_model(request: ModelOverrideRequest) -> dict[str, Any]:
        try:
            apply_candidates({request.role: make_candidate(request)}, persist=request.persist)
        except model_settings.ModelOverrideRejected as error:
            raise HTTPException(status_code=422, detail=error.message) from None
        logger.info("model connection updated", extra={"role": request.role or "*"})
        return model_report()

    @router.delete("/api/model")
    def clear_model(role: str = "") -> dict[str, Any]:
        with state.model_config_lock:
            state.saved_models.forget(role)
            if role:
                state.model_overrides.pop(role, None)
            else:
                state.model_override = None
                state.model_overrides.clear()
        return model_report()

    @router.post("/api/model/import/preview")
    def preview_models(request: ModelImportRequest) -> dict[str, Any]:
        from daedalus.application.model_profiles import parse

        try:
            candidates = parse(request.content, request.format)
        except model_settings.ModelOverrideRejected as error:
            raise HTTPException(status_code=422, detail=error.message) from None
        return {
            "profiles": [value.describe() for value in candidates.values()],
            "remote_hosts": sorted(
                {value.host for value in candidates.values() if not value.is_loopback}
            ),
            "persisted": False,
        }

    @router.post("/api/model/import")
    def import_models(request: ModelImportRequest) -> dict[str, Any]:
        from daedalus.application.model_profiles import parse

        try:
            candidates = parse(request.content, request.format)
            if (
                any(not value.is_loopback for value in candidates.values())
                and not request.acknowledge_remote
            ):
                raise model_settings.ModelOverrideRejected(
                    "导入包含非本机接口，请确认仓库内容会发送到这些接口后再应用"
                )
            apply_candidates(candidates, persist=request.persist)
        except model_settings.ModelOverrideRejected as error:
            raise HTTPException(status_code=422, detail=error.message) from None
        return model_report()

    @router.post("/api/model/models")
    def discover_models(request: ModelTestRequest) -> dict[str, Any]:
        try:
            candidate = make_candidate(request, probe=True, require_model=False)
            return {"ok": True, "models": candidate_client(candidate).list_models()}
        except DaedalusError as error:
            from daedalus.model.tls import connection_hint

            return {
                "ok": False,
                "models": [],
                "error": error.message,
                "error_code": error.code,
                "hint": connection_hint(error, discovery=True),
            }

    @router.post("/api/model/test")
    def test_model(request: ModelTestRequest) -> dict[str, Any]:
        try:
            candidate = make_candidate(request, probe=True)
        except model_settings.ModelOverrideRejected as error:
            raise HTTPException(status_code=422, detail=error.message) from None
        except DaedalusError as error:
            return {"ok": False, "error": error.message, "error_code": error.code}
        started = time.monotonic()
        try:
            completion = candidate_client(candidate).complete(
                [Message(role="user", content="Reply with the single word: ok")],
                temperature=0.0,
                max_tokens=512,
            )
        except DaedalusError as error:
            from daedalus.model.tls import connection_hint

            return {
                "ok": False,
                "base_url": candidate.base_url,
                "model": candidate.model,
                "loopback": candidate.is_loopback,
                "api_format": candidate.api_format,
                "error": error.message,
                "error_code": error.code,
                "hint": connection_hint(error),
            }
        return {
            "ok": True,
            "base_url": candidate.base_url,
            "model": candidate.model,
            "loopback": candidate.is_loopback,
            "api_format": candidate.api_format,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "reply": completion.text.strip()[:200],
            "reported_model": completion.model,
            "tokens": completion.total_tokens,
        }

    return router
