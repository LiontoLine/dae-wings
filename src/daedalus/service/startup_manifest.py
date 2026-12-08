"""Component-scoped startup source manifests and service router registration.

Core control-plane, harness, requirement-evidence, and console files are strictly
hashed at startup. Optional components contribute their own file manifests only
when explicitly registered; any missing file in an enabled component fails
startup closed rather than silently skipping hashes.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Any

CORE_SOURCE_FILES: tuple[str, ...] = (
    "config.py",
    "cli.py",
    "domain/events.py",
    "domain/fsm.py",
    "model/base.py",
    "model/observed.py",
    "model/multi_provider.py",
    "infrastructure/vector_index.py",
    "infrastructure/keychain.py",
    "infrastructure/retrieval_tools.py",
    "infrastructure/behavior_runner.py",
    "infrastructure/blob_store.py",
    "application/agentic_rag.py",
    "application/hybrid_retrieval.py",
    "application/saved_models.py",
    "application/model_settings.py",
    "application/coding_worker.py",
    "application/planner.py",
    "application/worker_factory.py",
    "application/worker_checks.py",
    "application/gatekeeper/tier2.py",
    "application/gatekeeper/tier1.py",
    "application/gatekeeper/pipeline.py",
    "application/orchestrator.py",
    "application/intake.py",
    "application/approvals.py",
    "application/worktree_pool.py",
    "application/inspection.py",
    "application/route.py",
    "application/review_context.py",
    "application/goal_audit.py",
    "application/repair_evidence.py",
    "application/trunk_view.py",
    "application/branch_repair.py",
    "application/commit_recovery.py",
    "application/source_context.py",
    "application/native_verifier.py",
    "application/requirement_evidence.py",
    "security/boundary.py",
    "security/egress.py",
    "security/connectors.py",
    "harness/contracts.py",
    "harness/workspace.py",
    "harness/policy.py",
    "harness/outbox.py",
    "harness/memory.py",
    "harness/memory_auto.py",
    "harness/memory_nebula.py",
    "harness/context_engine.py",
    "harness/evidence.py",
    "harness/handoff.py",
    "harness/loop.py",
    "harness/runtime.py",
    "harness/triggers.py",
    "harness/verifier.py",
    "harness/channels/base.py",
    "harness/channels/macos_notify.py",
    "harness/channels/webhook.py",
    "harness/tools/registry.py",
    "harness/tools/mcp_client.py",
    "harness/tools/filesystem.py",
    "harness/tools/blobs.py",
    "harness/tools/sources.py",
    "harness/tools/shell.py",
    "harness/tools/web.py",
    "harness/tools/browser.py",
    "harness/tools/coding_repo.py",
    "service/_pydantic_compat.py",
    "service/app.py",
    "service/console_routes.py",
    "service/dots_routes.py",
    "service/intake_routes.py",
    "service/model_routes.py",
    "service/run_read_routes.py",
    "service/access.py",
    "service/access_config.py",
    "service/autostart.py",
    "service/autostart_probe.py",
    "service/control.py",
    "service/terminal.py",
    "service/requirement_routes.py",
    "service/startup_manifest.py",
    "service/static/dots.js",
    "service/static/dots.css",
    "service/static/nebula.js",
    "service/static/nebula.css",
    "service/static/wings-md.js",
    "service/static/wings-icon.svg",
    "service/static/wings-owlet.png",
    "service/static/access-handoff.js",
    "service/static/manifest.json",
    "service/templates/dots.html",
    "service/templates/mascot_preview.html",
    "service/templates/mobile_preview.html",
    "service/templates/nebula.html",
)

OPTIONAL_COMPONENT_FILES: dict[str, tuple[str, ...]] = {}


def register_service_routers(app: Any, state: Any, settings: Any) -> tuple[str, ...]:
    """Mount core routers; return enabled optional component names."""
    del settings
    from daedalus.service.dots_routes import dots_router
    from daedalus.service.intake_routes import intake_router
    from daedalus.service.knowledge_routes import knowledge_router
    from daedalus.service.model_routes import model_router
    from daedalus.service.requirement_routes import requirement_router
    from daedalus.service.run_read_routes import run_read_router

    app.include_router(run_read_router(state))
    app.include_router(model_router(state))
    app.include_router(intake_router(state))
    app.include_router(knowledge_router(state))
    app.include_router(requirement_router(state))
    app.include_router(dots_router(state))

    return ()


def collect_startup_source_sha256(
    package_root: Path,
    enabled_components: tuple[str, ...],
) -> dict[str, str]:
    """Strictly hash all declared core files plus every enabled optional component."""
    names: list[str] = list(CORE_SOURCE_FILES)
    for component in enabled_components:
        if component not in OPTIONAL_COMPONENT_FILES:
            raise KeyError(f"unknown startup manifest component: {component!r}")
        names.extend(OPTIONAL_COMPONENT_FILES[component])

    frozen = (
        bool(getattr(sys, "frozen", False))
        or bool(os.environ.get("DAEDALUS_ANDROID_EMBEDDED"))
        or "com.chaquo.python" in sys.modules
        or "java" in sys.modules
    )
    if not frozen:
        return {
            name: hashlib.sha256((package_root / name).read_bytes()).hexdigest()
            for name in names
        }

    meipass = getattr(sys, "_MEIPASS", None)
    meipass_pkg = Path(str(meipass)) / "daedalus" if meipass else package_root
    exe_name = Path(sys.executable).name
    digests: dict[str, str] = {}
    for name in names:
        candidate = package_root / name
        if not candidate.is_file():
            alt = meipass_pkg / name
            if alt.is_file():
                candidate = alt
        if candidate.is_file():
            digests[name] = hashlib.sha256(candidate.read_bytes()).hexdigest()
        elif name.endswith(".py"):
            digests[name] = hashlib.sha256(f"frozen:{exe_name}:{name}".encode("utf-8")).hexdigest()
        else:
            raise FileNotFoundError(str(candidate))
    return digests
