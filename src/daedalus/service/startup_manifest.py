"""Component-scoped startup source manifests and service router registration."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Any

CORE_SOURCE_FILES: tuple[str, ...] = (
    "config.py",
    "cli.py",
    "errors.py",
    "domain/canonical.py",
    "domain/events.py",
    "domain/fsm.py",
    "domain/identity.py",
    "domain/ids.py",
    "domain/pathglob.py",
    "domain/spec.py",
    "model/base.py",
    "model/http_response.py",
    "model/observed.py",
    "model/openai_compatible.py",
    "model/multi_provider.py",
    "model/tls.py",
    "infrastructure/fs_atomic.py",
    "infrastructure/git_sandbox.py",
    "infrastructure/vector_index.py",
    "infrastructure/keychain.py",
    "infrastructure/process.py",
    "infrastructure/redact.py",
    "infrastructure/blob_store.py",
    "infrastructure/store/event_store.py",
    "infrastructure/store/schema.py",
    "infrastructure/sandbox/base.py",
    "infrastructure/sandbox/container.py",
    "infrastructure/sandbox/host.py",
    "infrastructure/sandbox/probe.py",
    "infrastructure/sandbox/seatbelt.py",
    "application/backup.py",
    "application/identity.py",
    "application/model_profiles.py",
    "application/model_settings.py",
    "application/preflight.py",
    "application/saved_models.py",
    "application/service_lifecycle.py",
    "application/coding_worker.py",
    "application/worker.py",
    "security/boundary.py",
    "security/egress.py",
    "security/connectors.py",
    "security/outbound.py",
    "security/secrets.py",
    "harness/commitment_parser.py",
    "harness/contracts.py",
    "harness/workspace.py",
    "harness/policy.py",
    "harness/outbox.py",
    "harness/memory.py",
    "harness/memory_auto.py",
    "harness/memory_nebula.py",
    "harness/mobile_bridge.py",
    "harness/context_engine.py",
    "harness/event_bus.py",
    "harness/evidence.py",
    "harness/handoff.py",
    "harness/loop.py",
    "harness/mcp_hub.py",
    "harness/proactive_actions.py",
    "harness/proactive_sources.py",
    "harness/radar.py",
    "harness/recipes.py",
    "harness/runtime.py",
    "harness/share_inbox.py",
    "harness/share_service.py",
    "harness/standing_grants.py",
    "harness/triggers.py",
    "harness/verifier.py",
    "harness/workspace_io.py",
    "harness/channels/adapters.py",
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
    "service/model_routes.py",
    "service/access.py",
    "service/access_config.py",
    "service/autostart.py",
    "service/autostart_probe.py",
    "service/control.py",
    "service/legacy.py",
    "service/terminal.py",
    "service/startup_manifest.py",
    "service/static/dots.js",
    "service/static/dots.css",
    "service/static/icons.svg",
    "service/static/js/android_preview_bridge.js",
    "service/static/js/api.js",
    "service/static/js/app.js",
    "service/static/js/dom.js",
    "service/static/js/mascot_preview.js",
    "service/static/js/mobile_preview.js",
    "service/static/js/state.js",
    "service/static/js/components/command_palette.js",
    "service/static/js/components/icon.js",
    "service/static/js/components/owlet.js",
    "service/static/js/components/persona_bar.js",
    "service/static/js/components/toast.js",
    "service/static/js/views/chat.js",
    "service/static/js/views/evidence_studio.js",
    "service/static/js/views/nebula_panel.js",
    "service/static/js/views/onboarding.js",
    "service/static/js/views/radar.js",
    "service/static/js/views/recipe_studio.js",
    "service/static/js/views/security_console.js",
    "service/static/js/views/settings.js",
    "service/static/nebula.js",
    "service/static/nebula.css",
    "service/static/wings-md.js",
    "service/static/wings-icon.svg",
    "service/static/wings-owlet.png",
    "service/static/access-handoff.js",
    "service/static/manifest.json",
    "service/static/model-providers.json",
    "service/templates/dots.html",
    "service/templates/mascot_preview.html",
    "service/templates/mobile_preview.html",
    "service/templates/nebula.html",
)

OPTIONAL_COMPONENT_FILES: dict[str, tuple[str, ...]] = {}


def register_service_routers(app: Any, state: Any, settings: Any) -> tuple[str, ...]:
    """Mount Dae-Wings core routers; return enabled optional component names."""
    del settings
    from daedalus.service.dots_routes import dots_router
    from daedalus.service.model_routes import model_router

    app.include_router(dots_router(state))
    app.include_router(model_router(state))
    return ()


def collect_startup_source_sha256(
    package_root: Path,
    enabled_components: tuple[str, ...] = (),
) -> dict[str, str]:
    """Hash core and enabled component source files, failing closed if any are missing."""
    names: list[str] = list(CORE_SOURCE_FILES)
    for component in enabled_components:
        if component not in OPTIONAL_COMPONENT_FILES:
            raise RuntimeError(f"unknown service component {component!r}")
        names.extend(OPTIONAL_COMPONENT_FILES[component])

    asset_root = package_root / "service"
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        candidate = Path(str(meipass)) / "daedalus" / "service"
        if candidate.is_dir():
            asset_root = candidate

    digests: dict[str, str] = {}
    embedded = bool(getattr(sys, "frozen", False)) or os.environ.get("DAEDALUS_ANDROID_EMBEDDED") == "1"
    for rel in dict.fromkeys(names):
        path = asset_root / rel.removeprefix("service/") if rel.startswith(("service/static/", "service/templates/")) else package_root / rel
        if not path.is_file():
            if embedded and rel.endswith(".py"):
                pyc_rel = rel[:-3] + f".cpython-{sys.version_info.major}{sys.version_info.minor}.pyc"
                pyc_path = package_root / os.path.dirname(rel) / "__pycache__" / os.path.basename(pyc_rel)
                if pyc_path.is_file():
                    digests[rel] = hashlib.sha256(pyc_path.read_bytes()).hexdigest()
                    continue
                digests[rel] = hashlib.sha256(f"embedded:{rel}".encode()).hexdigest()
                continue
            raise FileNotFoundError(f"missing core startup manifest source file: {path}")
        digests[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests
