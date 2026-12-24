"""HTTP service and operator console for Dae-Wings."""

from __future__ import annotations

import os
import sys
import threading
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from daedalus import __version__
from daedalus.application import model_settings
from daedalus.application.backup import (
    BackupError,
    create_backup,
    list_backups,
    open_workspace_store,
)
from daedalus.application.coding_worker import build_model_worker
from daedalus.application.identity import OwnerRegistry
from daedalus.application.observability import configure_logging, get_logger
from daedalus.application.saved_models import SavedModelProfiles
from daedalus.application.service_lifecycle import ServiceLifecycle
from daedalus.config import ConfigError, Settings, load_settings
from daedalus.domain.ids import new_id
from daedalus.domain.spec import MetaSpec
from daedalus.errors import DaedalusError
from daedalus.harness.runtime import DotsRuntime
from daedalus.infrastructure.fs_atomic import WorkspaceWriterLock
from daedalus.model.base import TokenBudget
from daedalus.model.multi_provider import build_client
from daedalus.model.observed import ObservedClient
from daedalus.model.openai_compatible import OpenAICompatibleClient
from daedalus.security.secrets import CapabilityDenied, SecretBroker

logger = get_logger("service")


def _service_asset_base() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        candidate = Path(str(meipass)) / "daedalus" / "service"
        if candidate.exists():
            return candidate
    return Path(__file__).parent


_SERVICE_BASE = _service_asset_base()
TEMPLATES_DIR = _SERVICE_BASE / "templates"
STATIC_DIR = _SERVICE_BASE / "static"


class RestoreRequest(BaseModel):
    source: str = Field(min_length=1)
    force: bool = False


class _ServiceDispatcher:
    """Thin adapter exposing live `DotsRuntime` in-flight missions to `/api/health` and `/api/service`."""

    def __init__(self) -> None:
        self._dots: DotsRuntime | None = None
        self._accepting = True

    def attach(self, dots: DotsRuntime) -> None:
        self._dots = dots

    def start(self) -> None:
        self._accepting = True

    def shutdown(self, *, wait: bool = True) -> None:
        del wait
        self._accepting = False

    def request_stop(self) -> None:
        self._accepting = False

    def busy_runs(self) -> list[str]:
        if self._dots is None:
            return []
        return self._dots.active_mission_ids()

    def active_runs(self) -> list[str]:
        return self.busy_runs()

    def describe(self) -> dict[str, Any]:
        active = self.busy_runs()
        return {"accepting": self._accepting, "status": "wings-runtime", "active_runs": active}


class ServiceState:
    """Everything the Dae-Wings routes need, built once from configuration."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        with ExitStack() as resources:
            self.store, writer = resources.enter_context(open_workspace_store(settings.workspace))
            settings.ensure_directories()
            self._initialize(settings, writer)
            self._resources = resources.pop_all()

    def _initialize(self, settings: Settings, writer: WorkspaceWriterLock) -> None:
        self.identity = OwnerRegistry(store=self.store, required=settings.identity.required)
        self.secret_broker = SecretBroker()
        self.dispatcher = _ServiceDispatcher()
        self.startup_findings: list[dict[str, Any]] = []
        self.model_override: model_settings.ModelOverride | None = None
        self.model_overrides: dict[str, model_settings.ModelOverride] = {}
        self.model_config_lock = threading.RLock()
        self.saved_models = SavedModelProfiles(settings.workspace.root_path)
        restored = self.saved_models.load()
        self.model_override = restored.get("")
        self.model_overrides.update({role: value for role, value in restored.items() if role})
        self.lifecycle = ServiceLifecycle(self.store, settings.workspace.root_path)
        self.dots = DotsRuntime(
            store=self.store,
            writer_lock=writer,
            workspace_root=settings.workspace.root_path,
            identity=self.identity,
            model_factory=lambda: self.build_model_client(self.settings.default_role),
            coding_worker_factory=lambda _repo, _goal: build_model_worker(
                self.build_task_client("coder", "structured_edit"),
                budget=TokenBudget(max_tokens_per_run=settings.quota.max_tokens_per_run),
            ),
            console_base_url=f"http://{settings.service.host}:{settings.service.port}",
        )
        self.dispatcher.attach(self.dots)
        self._closed = False

    def close(self, *, drain: bool = True) -> None:
        if self._closed:
            return
        from daedalus.service.control import pending_note

        self.lifecycle.record["model_connections_need_reentry"] = any(
            value is not None and not value.persisted for value in (self.model_override, *self.model_overrides.values())
        )
        self.lifecycle.stopping(pending_note(self.settings) or "服务退出，保留断点；下次启动等待人工审查")
        self.dispatcher.shutdown(wait=drain)
        self.dots.close()
        try:
            if drain:
                self.lifecycle.stopped()
        finally:
            self._resources.close()
            self._closed = True

    def build_task_client(self, role: str, purpose: str):
        client = self.build_model_client(role)
        factory = getattr(client, "for_task", None)
        return factory(purpose) if callable(factory) else client

    def observed_client(self, client, role: str):
        def report(record: dict[str, Any]) -> None:
            labels = {
                "role": role,
                "request_id": new_id("model-request"),
                "ok": record["ok"],
                "error_code": record["error_code"],
                "inference_profile": record.get("inference_profile", "configured"),
            }
            if "http_status" in record:
                labels["http_status"] = record["http_status"]
            self.store.record_metric(name="provider_attempts", value=1, unit="count", labels=labels)
            self.store.record_metric(name="provider_latency_ms", value=record["latency_ms"], unit="ms", labels=labels)
            if record["usage_known"]:
                self.store.record_metric(name="provider_reported_tokens", value=record["tokens"], unit="tokens", labels=labels)
                for name in ("prompt_tokens", "completion_tokens"):
                    if record.get(name) is not None:
                        self.store.record_metric(name="provider_" + name, value=record[name], unit="tokens", labels=labels)
                usage = record.get("usage_details", {})
                cached = usage.get(
                    "prompt_cache_hit_tokens",
                    usage.get("prompt_tokens_details", {}).get("cached_tokens", usage.get("input_tokens_details", {}).get("cached_tokens")),
                )
                uncached = usage.get("prompt_cache_miss_tokens")
                for name, value in (("cached_input_tokens", cached), ("uncached_input_tokens", uncached)):
                    if value is not None:
                        self.store.record_metric(name="provider_" + name, value=value, unit="tokens", labels=labels)
            else:
                self.store.record_metric(name="provider_usage_unknown", value=1, unit="count", labels=labels)

        return ObservedClient(client, report)

    def build_model_client(self, role: str = "") -> OpenAICompatibleClient:
        with self.model_config_lock:
            return self._build_model_client(role)

    def _build_model_client(self, role: str = "") -> OpenAICompatibleClient:
        wanted = role or self.settings.default_role
        override = self.model_overrides.get(wanted) or self.model_override
        if override is not None and override.applies_to(wanted):
            stored_key = self.saved_models.resolve(override) if override.credential_ref else None
            if stored_key:
                self.secret_broker.register_secret(stored_key)
            elif override.api_key:
                self.secret_broker.register_secret(override.api_key)

            def resolve_override() -> str:
                if stored_key:
                    self.secret_broker.register_secret(stored_key)
                    return stored_key
                if override.api_key or not override.api_key_env:
                    if override.api_key:
                        self.secret_broker.register_secret(override.api_key)
                    return override.api_key
                grant = self.secret_broker.request("model.api_key", scope=override.api_key_env)
                return self.secret_broker.redeem(grant, allow_fallback=False)

            return self.observed_client(
                build_client(override.as_provider(), name=f"console-{wanted}", api_key_resolver=resolve_override),
                wanted,
            )

        if self.saved_models.restore_error:
            raise DaedalusError(self.saved_models.restore_error)
        provider = self.settings.provider(wanted)
        allow_fallback = provider.api_format == "openai_chat" and provider.provider == "custom"

        def resolve() -> str:
            if not provider.api_key_env:
                return ""
            grant = self.secret_broker.request("model.api_key", scope=provider.api_key_env)
            try:
                return self.secret_broker.redeem(grant, allow_fallback=allow_fallback)
            except CapabilityDenied as error:
                raise DaedalusError(
                    f"no credential available for role {provider.name!r}: set "
                    f"{provider.api_key_env} in the environment before starting the "
                    f"service. {error.message}"
                ) from error

        return self.observed_client(
            build_client(provider, name=f"service-{provider.name}", api_key_resolver=resolve),
            wanted,
        )

    def build_worker(
        self,
        *,
        use_model: bool,
        enable_review: bool,
        budget: TokenBudget | None = None,
        repo_path: str = "",
    ) -> tuple[Any, Any]:
        """Return `(coding_worker, optional_review_handle)` using configured role clients."""
        del use_model, repo_path
        from types import SimpleNamespace

        shared = budget or TokenBudget()
        coder_client = self.build_task_client("coder", "structured_edit")
        worker = build_model_worker(coder_client, budget=shared)
        review = SimpleNamespace(reviewer=SimpleNamespace(client=self.build_task_client("reviewer", "structured_review"))) if enable_review else None
        return worker, review


def create_app(settings: Settings | None = None, *, config_path: str = "") -> FastAPI:
    configure_logging()
    resolved = settings or load_settings(config_path or None)
    from daedalus.service.access import AccessControl, install_access

    AccessControl(resolved).validate_bind()
    state = ServiceState(resolved)
    state.dispatcher.start()

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        try:
            yield
        finally:
            state.close()

    app = FastAPI(
        title="Daedalus",
        version=__version__,
        description="Dae-Wings personal agent workspace and local HTTP runtime.",
        lifespan=_lifespan,
    )
    install_access(app, resolved)

    @app.exception_handler(RequestValidationError)
    async def model_validation_error(request: Request, error: RequestValidationError):
        if request.url.path.startswith("/api/model"):
            return JSONResponse(status_code=422, content={"detail": "模型配置字段无效，请检查字段类型与必填项；输入原文不会回显"})
        if request.url.path.startswith("/api/dots"):
            return JSONResponse(status_code=422, content={"detail": "Dots 请求字段无效，请检查参数类型与必填项；输入原文不会回显"})
        from fastapi.exception_handlers import request_validation_exception_handler

        return await request_validation_exception_handler(request, error)

    @app.exception_handler(DaedalusError)
    async def _domain_error(_request: Request, error: DaedalusError) -> JSONResponse:
        status = 400 if isinstance(error, ConfigError) else 409
        from daedalus.infrastructure.keychain import SecureCredentialError

        if isinstance(error, SecureCredentialError):
            status = 503
        return JSONResponse(status_code=status, content={"error": error.to_payload()})

    app.state.daedalus = state
    from daedalus.service.startup_manifest import collect_startup_source_sha256, register_service_routers

    try:
        enabled_components = register_service_routers(app, state, resolved)
        package_root = Path(__file__).resolve().parents[1]
        startup_source_sha256 = collect_startup_source_sha256(package_root, enabled_components)
    except Exception:
        state.close()
        raise
    if TEMPLATES_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR)) if TEMPLATES_DIR.is_dir() else None

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "workspace": str(state.settings.workspace.root_path),
            "database": str(state.settings.workspace.database_path),
            "dispatcher": state.dispatcher.describe(),
            "startup_findings": len(state.startup_findings),
            "service_session_id": state.lifecycle.session_id,
            "process_id": os.getpid(),
            "enabled_components": list(enabled_components),
            "startup_source_sha256": startup_source_sha256,
        }

    @app.get("/api/config")
    def config() -> dict[str, Any]:
        return state.settings.describe()

    @app.get("/api/meta-spec")
    def meta_spec() -> dict[str, Any]:
        return MetaSpec.default().to_dict()

    @app.get("/api/isolation")
    def isolation(isolation_level: str = "") -> dict[str, Any]:
        from daedalus.application.preflight import run_preflight

        return run_preflight(state.settings, requested=isolation_level, store=state.store).describe()

    @app.get("/api/backups")
    def backups() -> dict[str, Any]:
        return {"backups": list_backups(state.settings.workspace)}

    @app.get("/api/owners")
    def owners(include_revoked: bool = False) -> dict[str, Any]:
        return {**state.identity.describe(), "owners": [owner.to_payload() for owner in state.identity.list(include_revoked=include_revoked)]}

    @app.get("/api/metrics")
    def metrics() -> dict[str, Any]:
        return state.store.metric_summary()

    @app.get("/api/alerts")
    def alerts() -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        pending_approvals = state.dots.list_approvals(status="AWAITING_APPROVAL")
        if pending_approvals:
            items.append({"code": "pending_approvals", "severity": "warning", "count": len(pending_approvals)})
        reminders = state.lifecycle.describe(state.dispatcher.busy_runs()).get("reminders", [])
        if reminders:
            items.append({"code": "unfinished_missions", "severity": "info", "count": len(reminders)})
        att_count = state.dots.proactive.count_attention_reminders()
        if att_count:
            items.append({"code": "reminder_delivery_attention", "severity": "warning", "count": att_count})
        return {"status": "attention" if items else "ok", "alert_count": len(items), "alerts": items}

    @app.get("/api/dots/coding-receipts")
    def coding_receipts(limit: int = 20) -> dict[str, Any]:
        events = state.store.list_events_by_prefix("coding_repo:", limit=limit)
        return {
            "receipts": [
                {
                    "event_id": ev.event_id,
                    "aggregate_id": ev.aggregate_id,
                    "execution_id": ev.execution_id,
                    "event_type": ev.event_type,
                    "timestamp": ev.timestamp,
                    **dict(ev.payload),
                }
                for ev in events
            ]
        }

    @app.get("/api/history/runs")
    def historical_runs() -> dict[str, Any]:
        """Read-only view of historical engineering `runs` retained in SQLite."""
        return {"runs": state.store.list_runs()}

    @app.get("/api/history/runs/{run_id}")
    def historical_run_detail(run_id: str) -> dict[str, Any]:
        run = state.store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"historical run not found: {run_id}")
        seen: set[str] = set()
        events: list[dict[str, Any]] = []
        for agg in (f"run:{run_id}", run_id):
            for ev in state.store.events_for(agg):
                if ev.event_id not in seen:
                    seen.add(ev.event_id)
                    events.append(ev.to_dict())
        return {"run": run, "events": events}

    @app.post("/api/backup")
    def backup(label: str = "") -> dict[str, Any]:
        try:
            return create_backup(state.settings.workspace, label=label).describe()
        except BackupError as error:
            raise HTTPException(status_code=409, detail=error.message) from error

    @app.post("/api/restore")
    def restore(request: RestoreRequest) -> dict[str, Any]:
        del request
        raise HTTPException(
            status_code=409,
            detail="服务运行期间禁止热覆盖活动数据库（避免 WAL/文件句柄分裂）；请先停止服务后执行 `daedalus restore`。",
        )

    if templates is not None:
        from daedalus.service.console_routes import console_router

        app.include_router(console_router(state, templates))

    return app


def main() -> None:  # pragma: no cover - exercised through the console
    import argparse

    import uvicorn

    parser = argparse.ArgumentParser(prog="daedalus serve")
    parser.add_argument("--config", default="")
    parser.add_argument("--host", default="")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--log-level", default="info")
    args = parser.parse_args()
    try:
        settings = load_settings(
            args.config or None,
            host=args.host or None,
            port=args.port or None,
        )
    except ConfigError as error:
        raise SystemExit(f"configuration error: {error.message}") from error

    app = create_app(settings)
    print(
        f"Daedalus console on http://{settings.service.host}:{settings.service.port}\n"
        f"  workspace: {settings.workspace.root_path}\n"
        f"  database : {settings.workspace.database_path}"
    )
    uvicorn.run(app, host=settings.service.host, port=settings.service.port, log_level=args.log_level, proxy_headers=False)


if __name__ == "__main__":  # pragma: no cover
    main()
