"""Daedalus / Dae-Wings command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from daedalus import __version__
from daedalus.config import ConfigError, Settings, load_settings
from daedalus.domain.spec import MetaSpec
from daedalus.errors import DaedalusError
from daedalus.infrastructure.store import EventStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="daedalus",
        description="Dae-Wings personal agent workbench and local runtime control.",
    )
    parser.add_argument("--version", action="version", version=f"daedalus {__version__}")
    parser.add_argument("--config", dest="console_config", default="", help="terminal console configuration")
    parser.add_argument("--open", dest="console_open", action="store_true", help="also open the web workspace")
    parser.add_argument(
        "--restart",
        dest="console_restart",
        action="store_true",
        help="gracefully restart Daedalus on the same port before entering the console",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    init = sub.add_parser("init", help="write a documented daedalus.toml")
    init.add_argument("path", nargs="?", default="")
    init.add_argument("--path", dest="opt_path", default="", help="destination config file path")
    init.add_argument("--workspace", default="", help="initial workspace root written into [workspace].root")
    init.add_argument("--force", action="store_true")

    cfg = sub.add_parser("config", help="show effective configuration and where it came from")
    cfg.add_argument("--config", default="")
    cfg.add_argument("--workspace", default="")

    owners = sub.add_parser("owners", help="manage the Spec §3.2 owner registry")
    owner_actions = owners.add_subparsers(dest="action", required=True)
    for name in ("add", "revoke", "list", "status"):
        p = owner_actions.add_parser(name, help=f"{name} owner")
        p.add_argument("--config", default="")
        p.add_argument("--workspace", default="")
        if name in {"add", "revoke"}:
            p.add_argument("--owner-id", required=True)
        if name == "add":
            p.add_argument("--role", required=True, choices=["viewer", "operator", "reviewer", "owner"])
            p.add_argument("--secret-env", required=True)
            p.add_argument("--display-name", default="")
        if name == "list":
            p.add_argument("--include-revoked", action="store_true")

    backup = sub.add_parser("backup", help="snapshot the event store and verify it")
    backup.add_argument("--config", default="")
    backup.add_argument("--workspace", default="")
    backup.add_argument("--label", default="")

    restore = sub.add_parser("restore", help="restore a workspace snapshot")
    restore.add_argument("--config", default="")
    restore.add_argument("--workspace", default="")
    restore.add_argument("--from", dest="source", required=True)
    restore.add_argument("--force", action="store_true")

    preflight = sub.add_parser("preflight", help="probe available process isolation drivers")
    preflight.add_argument("--config", default="")
    preflight.add_argument("--workspace", default="")
    preflight.add_argument("--isolation", default="")

    serve = sub.add_parser("serve", help="run the HTTP service and operator console")
    serve.add_argument("--config", default="")
    serve.add_argument("--host", default="")
    serve.add_argument("--port", type=int, default=0)
    serve.add_argument("--log-level", default="info")

    service = sub.add_parser("service", help="one-click local service control")
    service.add_argument("action", choices=["start", "stop", "restart", "toggle", "status", "supervise"])
    service.add_argument("--config", default="")
    service.add_argument("--open", action="store_true", help="open the console after starting")
    service.add_argument("--wait-lock", type=float, default=0, help=argparse.SUPPRESS)

    sub.add_parser("meta", help="show the Meta-Spec boundary in force")

    doctor = sub.add_parser("doctor", help="run local diagnostics (runtime, SQLite FTS5, isolation, manifest, model, backups)")
    doctor.add_argument("--config", default="")
    doctor.add_argument("--workspace", default="")
    doctor.add_argument("--json", dest="as_json", action="store_true")

    brief = sub.add_parser("brief", help="show the daily work brief (changed sources, approvals, drafts, evidence gaps)")
    brief.add_argument("--day", default="")
    brief.add_argument("--config", default="")
    brief.add_argument("--workspace", default="")
    brief.add_argument("--json", dest="as_json", action="store_true")

    ingest = sub.add_parser("ingest", help="safely ingest local file(s) or directory into mission sources/ and index them")
    ingest.add_argument("path", help="local file or directory path to ingest")
    ingest.add_argument("--mission", required=True, help="target mission_id")
    ingest.add_argument("--config", default="")
    ingest.add_argument("--workspace", default="")
    ingest.add_argument("--json", dest="as_json", action="store_true")

    recipe = sub.add_parser("recipe", help="list or run Dae-Wings workflow recipes")
    recipe_actions = recipe.add_subparsers(dest="action", required=True)
    rec_list = recipe_actions.add_parser("list", help="list available recipes")
    rec_list.add_argument("--config", default="")
    rec_list.add_argument("--workspace", default="")
    rec_list.add_argument("--json", dest="as_json", action="store_true")
    rec_run = recipe_actions.add_parser("run", help="run a workflow recipe")
    rec_run.add_argument("recipe_id", help="recipe_id to run")
    rec_run.add_argument("--mission", default="")
    rec_run.add_argument("--extra-input", default="")
    rec_run.add_argument("--wait", action="store_true")
    rec_run.add_argument("--config", default="")
    rec_run.add_argument("--workspace", default="")
    rec_run.add_argument("--json", dest="as_json", action="store_true")

    approvals = sub.add_parser("approvals", help="list, approve (via OwnerRegistry), or reject pending outbox approvals")
    appr_actions = approvals.add_subparsers(dest="action", required=True)
    appr_list = appr_actions.add_parser("list", help="list outbox approvals")
    appr_list.add_argument("--status", default="")
    appr_list.add_argument("--mission", default="")
    appr_list.add_argument("--config", default="")
    appr_list.add_argument("--workspace", default="")
    appr_list.add_argument("--json", dest="as_json", action="store_true")
    appr_ok = appr_actions.add_parser("approve", help="approve an outbox intent with OwnerRegistry verification")
    appr_ok.add_argument("outbox_id", help="outbox_id to approve")
    appr_ok.add_argument("--actor", required=True, help="approving owner_id")
    appr_ok.add_argument("--token", "--signature", dest="token", default="", help="HMAC signature token when identity is enforced")
    appr_ok.add_argument("--no-resume", action="store_true", help="do not auto-resume mission after approval")
    appr_ok.add_argument("--config", default="")
    appr_ok.add_argument("--workspace", default="")
    appr_ok.add_argument("--json", dest="as_json", action="store_true")
    appr_rej = appr_actions.add_parser("reject", help="reject an outbox intent with OwnerRegistry verification")
    appr_rej.add_argument("outbox_id", help="outbox_id to reject")
    appr_rej.add_argument("--actor", required=True, help="rejecting actor")
    appr_rej.add_argument("--token", "--signature", dest="token", default="", help="HMAC signature token when identity is enforced")
    appr_rej.add_argument("--reason", default="rejected_by_cli")
    appr_rej.add_argument("--config", default="")
    appr_rej.add_argument("--workspace", default="")
    appr_rej.add_argument("--json", dest="as_json", action="store_true")
    return parser


def _resolve_settings(args: argparse.Namespace) -> Settings:
    return load_settings(
        getattr(args, "config", "") or None,
        workspace_root=getattr(args, "workspace", "") or None,
    )


def _resolve_workspace(args: argparse.Namespace) -> str:
    settings = _resolve_settings(args)
    return getattr(args, "workspace", "") or str(settings.workspace.root_path)


def _open_store(workspace: str) -> EventStore:
    root = Path(workspace).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    return EventStore(root / "daedalus.db")


def cmd_init(args: argparse.Namespace) -> int:
    from daedalus.config import write_example_config

    target = args.opt_path or args.path or "daedalus.toml"
    path = write_example_config(target, force=args.force, workspace_root=args.workspace)
    print(f"wrote {path}")
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    from daedalus.application.preflight import run_preflight

    settings = _resolve_settings(args)
    settings.ensure_directories()
    payload = settings.describe()
    payload["isolation"] = run_preflight(settings).describe()["selected"]
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def cmd_owners(args: argparse.Namespace) -> int:
    from daedalus.application.identity import OwnerRegistry
    from daedalus.domain.identity import Role

    workspace = _resolve_workspace(args)
    settings = _resolve_settings(args)
    with _open_store(workspace) as store:
        registry = OwnerRegistry(store=store, required=settings.identity.required)
        if args.action == "add":
            owner = registry.enroll(
                args.owner_id,
                role=Role(args.role),
                secret_env=args.secret_env,
                display_name=args.display_name,
            )
            print(json.dumps({"enrolled": owner.to_payload(), **registry.describe()}, indent=2, sort_keys=True))
            return 0
        if args.action == "revoke":
            removed = registry.revoke(args.owner_id)
            print(json.dumps({"revoked": removed, "owner_id": args.owner_id, **registry.describe()}, indent=2, sort_keys=True))
            return 0 if removed else 1
        describe = registry.describe()
        if args.action == "status":
            print(json.dumps(describe, indent=2, sort_keys=True))
            return 0
        owners = registry.list(include_revoked=bool(args.include_revoked))
        print(json.dumps({**describe, "owners": [o.to_payload() for o in owners]}, indent=2, sort_keys=True))
        return 0


def cmd_backup(args: argparse.Namespace) -> int:
    from daedalus.application.backup import create_backup

    settings = _resolve_settings(args)
    settings.ensure_directories()
    result = create_backup(settings.workspace, label=args.label)
    print(json.dumps(result.describe(), indent=2, sort_keys=True))
    return 0 if result.verified else 2


def cmd_restore(args: argparse.Namespace) -> int:
    from daedalus.application.backup import restore_backup

    settings = _resolve_settings(args)
    result = restore_backup(settings.workspace, source=args.source, force=args.force)
    print(json.dumps(result.describe(), indent=2, sort_keys=True))
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    from daedalus.application.preflight import run_preflight

    settings = _resolve_settings(args)
    with _open_store(str(settings.workspace.root_path)) as store:
        report = run_preflight(settings, requested=args.isolation, store=store)
    print(json.dumps(report.describe(), indent=2, ensure_ascii=False))
    selected = next((d for d in report.drivers if d.driver == report.selected), None)
    return 0 if selected and selected.available and selected.process_isolation.enforced else 1


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from daedalus.service.app import create_app

    try:
        settings = load_settings(args.config or None, host=args.host or None, port=args.port or None)
    except ConfigError as error:
        raise SystemExit(f"configuration error: {error.message}") from error

    app = create_app(settings)
    print(
        f"Daedalus console: http://{settings.service.host}:{settings.service.port}\n"
        f"  workspace: {settings.workspace.root_path}\n"
        f"  database : {settings.workspace.database_path}"
    )
    uvicorn.run(app, host=settings.service.host, port=settings.service.port, log_level=args.log_level, proxy_headers=False)
    return 0


def cmd_service(args: argparse.Namespace) -> int:
    from daedalus.service.control import command, default_config, supervise

    config = Path(args.config).expanduser().resolve() if args.config else default_config()
    if args.action == "supervise":
        return supervise(config, lock_timeout=max(0, min(120, args.wait_lock)))
    result = command(args.action, config, open_browser=args.open)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_console(args: argparse.Namespace) -> int:
    from daedalus.service.terminal import run_console

    options: dict[str, object] = {"config_path": args.console_config, "open_browser": args.console_open}
    if args.console_restart:
        options["restart"] = True
    return run_console(**options)  # type: ignore[arg-type]


def cmd_meta(_args: argparse.Namespace) -> int:
    print(json.dumps(MetaSpec.default().to_dict(), indent=2, sort_keys=True))
    return 0


def _open_cli_runtime(settings: Settings):
    """Open an offline-safe DotsRuntime for CLI commands (remember to close in finally)."""
    import os

    from daedalus.application.identity import OwnerRegistry
    from daedalus.harness.runtime import DotsRuntime
    from daedalus.model.multi_provider import build_client
    from daedalus.model.openai_compatible import OpenAICompatibleClient

    settings.ensure_directories()
    store = EventStore(settings.workspace.database_path)
    identity = OwnerRegistry(store=store, required=settings.identity.required)

    def _model_factory():
        if settings.providers:
            prov = settings.provider(settings.default_role)
            return build_client(
                prov,
                api_key_resolver=lambda: os.environ.get(prov.api_key_env, "") if prov.api_key_env else "",
            )
        return OpenAICompatibleClient(
            model="unconfigured",
            base_url="http://127.0.0.1:0/v1",
            api_key_resolver=lambda: "",
            timeout_sec=5,
        )

    runtime = DotsRuntime(
        store=store,
        workspace_root=settings.workspace.root_path,
        identity=identity,
        model_factory=_model_factory,
        enable_vector_memory=False,
    )
    return store, runtime


def cmd_doctor(args: argparse.Namespace) -> int:
    import os
    import sqlite3

    import pydantic

    from daedalus.application.preflight import run_preflight
    from daedalus.harness.evidence import sqlite_fts5_available
    from daedalus.service.startup_manifest import collect_startup_source_sha256

    settings = _resolve_settings(args)
    settings.ensure_directories()

    with _open_store(str(settings.workspace.root_path)) as store:
        preflight_report = run_preflight(settings, store=store).describe()

    manifest_ok = True
    manifest_files_count = 0
    manifest_error = ""
    try:
        digests = collect_startup_source_sha256(Path(__file__).resolve().parent)
        manifest_files_count = len(digests)
    except Exception as err:  # noqa: BLE001
        manifest_ok = False
        manifest_error = str(err)

    default_prov = settings.providers.get(settings.default_role) if settings.providers else None
    if default_prov is not None:
        prov_name = str(default_prov.name)
        model_name = str(default_prov.model)
        api_key_env = str(default_prov.api_key_env or "")
        api_key_present = bool(
            (api_key_env and os.environ.get(api_key_env))
            or "127.0.0.1" in str(default_prov.base_url)
            or "localhost" in str(default_prov.base_url)
        )
    else:
        prov_name = ""
        model_name = ""
        api_key_present = False
    backups_dir = settings.workspace.root_path / "backups"
    latest_backup = ""
    backup_count = 0
    if backups_dir.is_dir():
        def _safe_mtime(p: Path) -> float:
            try:
                return p.stat().st_mtime
            except OSError:
                return 0.0

        b_items = sorted(
            (p for p in backups_dir.iterdir() if not p.name.startswith(".")),
            key=_safe_mtime,
            reverse=True,
        )
        backup_count = len(b_items)
        if b_items:
            latest_backup = b_items[0].name

    payload = {
        "ok": manifest_ok,
        "version": __version__,
        "python_version": sys.version.split()[0],
        "pydantic_version": getattr(pydantic, "__version__", "unknown"),
        "sqlite_version": sqlite3.sqlite_version,
        "fts5_available": sqlite_fts5_available(),
        "isolation": {
            "selected": preflight_report.get("selected"),
            "drivers": preflight_report.get("drivers", []),
        },
        "startup_manifest": {
            "ok": manifest_ok,
            "files_hashed": manifest_files_count,
            "error": manifest_error,
        },
        "model": {
            "provider": prov_name,
            "model": model_name,
            "configured": api_key_present,
        },
        "backups": {
            "count": backup_count,
            "latest": latest_backup,
        },
        "workspace_root": str(settings.workspace.root_path),
    }
    if getattr(args, "as_json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(
            f"Dae-Wings Doctor ({__version__})\n"
            f"  Python    : {payload['python_version']} | Pydantic {payload['pydantic_version']}\n"
            f"  SQLite    : {payload['sqlite_version']} | FTS5={'YES' if payload['fts5_available'] else 'NO'}\n"
            f"  Isolation : {payload['isolation']['selected']}\n"
            f"  Manifest  : {'OK' if manifest_ok else 'FAILED'} ({manifest_files_count} files)\n"
            f"  Model     : {payload['model']['provider']}/{payload['model']['model']} (configured={api_key_present})\n"
            f"  Backups   : {backup_count} (latest={latest_backup or 'none'})"
        )
    return 0 if manifest_ok else 1


def cmd_brief(args: argparse.Namespace) -> int:
    from daedalus.harness.share_service import build_work_brief

    settings = _resolve_settings(args)
    store, runtime = _open_cli_runtime(settings)
    try:
        brief = build_work_brief(runtime, day_iso=args.day)
    finally:
        runtime.close()
        store.close()
    if getattr(args, "as_json", False):
        print(json.dumps(brief, indent=2, ensure_ascii=False))
    else:
        print(brief.get("rendered_markdown") or "")
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    import base64
    import os

    from daedalus.harness.evidence import (
        _IGNORED_DIRS,
        _OOXML_SUFFIXES,
        _SOURCE_SUFFIXES,
        MAX_OOXML_ARCHIVE_BYTES,
        MAX_SOURCES_PER_BATCH,
        MAX_TEXT_EXTRACT_BYTES,
        SourceEvidenceError,
        extract_source_document,
        safe_read_bounded_file,
        sanitize_source_filename,
    )
    from daedalus.harness.share_service import ingest_source_files_extended
    from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any, normalize_path

    max_batch_bytes = 32 * 1024 * 1024
    target = Path(args.path).expanduser()
    if target.is_symlink():
        raise SourceEvidenceError(f"refusing to ingest symlink path: {args.path!r}")
    if not target.exists():
        err_payload = {"ok": False, "error": f"path not found: {args.path}"}
        if getattr(args, "as_json", False):
            print(json.dumps(err_payload, ensure_ascii=False))
        else:
            print(f"error: {err_payload['error']}", file=sys.stderr)
        return 1

    uploads: list[dict[str, str]] = []
    seen_safe_names: dict[str, str] = {}
    total_bytes = 0

    def _stage_one(base_root: Path, rel_posix: str) -> None:
        nonlocal total_bytes
        if len(uploads) >= MAX_SOURCES_PER_BATCH:
            raise SourceEvidenceError(f"单次最多摄取 {MAX_SOURCES_PER_BATCH} 个素材文件")
        leaf_name = rel_posix.rsplit("/", 1)[-1]
        safe_name = sanitize_source_filename(leaf_name)
        if safe_name in seen_safe_names:
            raise SourceEvidenceError(
                f"目录内存在重名素材冲突：{safe_name!r}（{seen_safe_names[safe_name]} 与 {rel_posix}），已拒绝静默覆盖"
            )
        suffix = Path(leaf_name).suffix.lower()
        file_cap = MAX_OOXML_ARCHIVE_BYTES if suffix in _OOXML_SUFFIXES else MAX_TEXT_EXTRACT_BYTES
        raw, _st = safe_read_bounded_file(base_root, rel_posix, max_bytes=file_cap, check_policy=True)
        if total_bytes + len(raw) > max_batch_bytes:
            raise SourceEvidenceError(f"单次摄取总体积超过上限（{max_batch_bytes // (1024 * 1024)} MB）")
        # Stream-validate format limits & credentials BEFORE opening runtime or touching workspace.
        extract_source_document(raw, filename=safe_name, scan_secrets=True)
        seen_safe_names[safe_name] = rel_posix
        total_bytes += len(raw)
        if suffix in _OOXML_SUFFIXES:
            uploads.append({"name": safe_name, "content_base64": base64.b64encode(raw).decode("ascii")})
        else:
            try:
                uploads.append({"name": safe_name, "content": raw.decode("utf-8")})
            except UnicodeDecodeError:
                uploads.append({"name": safe_name, "content_base64": base64.b64encode(raw).decode("ascii")})

    if target.is_file():
        norm_leaf = normalize_path(target.name)
        if not norm_leaf or target.name.startswith(".") or matches_any(ALWAYS_DENIED_PATHS, norm_leaf, case_sensitive=False):
            raise SourceEvidenceError(f"refusing to ingest hidden or denied file: {args.path!r}")
        if target.suffix.lower() not in _SOURCE_SUFFIXES:
            raise SourceEvidenceError(f"unsupported source file format: {target.suffix!r}")
        _stage_one(target.parent.resolve(), target.name)
    elif target.is_dir():
        root_dir = target.resolve()
        dir_stack: list[tuple[Path, str]] = [(root_dir, "")]
        while dir_stack:
            cur_dir, rel_dir = dir_stack.pop()
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
            sub_dirs: list[tuple[Path, str]] = []
            for entry in entries:
                ename = entry.name
                if ename.startswith(".") or ename.casefold() in _IGNORED_DIRS:
                    continue
                try:
                    if entry.is_symlink():
                        continue
                    rel_posix = f"{rel_dir}/{ename}" if rel_dir else ename
                    norm_rel = normalize_path(rel_posix)
                    if not norm_rel or matches_any(ALWAYS_DENIED_PATHS, norm_rel, case_sensitive=False):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if matches_any(ALWAYS_DENIED_PATHS, f"{norm_rel}/_", case_sensitive=False):
                            continue
                        sub_dirs.append((Path(entry.path), norm_rel))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                if Path(ename).suffix.lower() in _SOURCE_SUFFIXES:
                    _stage_one(root_dir, norm_rel)
            for sd in reversed(sub_dirs):
                dir_stack.append(sd)

    if not uploads:
        err_payload = {"ok": False, "error": f"no supported source files found at {args.path}"}
        if getattr(args, "as_json", False):
            print(json.dumps(err_payload, ensure_ascii=False))
        else:
            print(f"error: {err_payload['error']}", file=sys.stderr)
        return 1

    settings = _resolve_settings(args)
    store, runtime = _open_cli_runtime(settings)
    try:
        res = ingest_source_files_extended(runtime, args.mission, uploads, actor="cli_ingest")
    finally:
        runtime.close()
        store.close()

    out = {"ok": True, **res}
    if getattr(args, "as_json", False):
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"ingested {len(res.get('sources') or [])} source(s) into mission {args.mission}")
    return 0


def cmd_recipe(args: argparse.Namespace) -> int:
    settings = _resolve_settings(args)
    store, runtime = _open_cli_runtime(settings)
    try:
        if args.action == "list":
            recipes = runtime.recipes.list_recipes()
            payload = {"ok": True, "recipes": recipes, "count": len(recipes)}
            if getattr(args, "as_json", False):
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                for r in recipes:
                    print(f"- {r['recipe_id']}: {r['name']} ({r.get('category', '')})")
            return 0
        if args.action == "run":
            rec = runtime.recipes.get_recipe(args.recipe_id)
            if rec is None:
                err_out = {"ok": False, "error": f"unknown recipe {args.recipe_id!r}"}
                if getattr(args, "as_json", False):
                    print(json.dumps(err_out, ensure_ascii=False))
                else:
                    print(f"error: {err_out['error']}", file=sys.stderr)
                return 1
            res = runtime.run_recipe(
                args.recipe_id,
                mission_id=args.mission,
                extra_input=args.extra_input,
                wait=bool(args.wait),
                actor="cli_recipe",
            )
            payload = {"ok": True, **res}
            if getattr(args, "as_json", False):
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(f"triggered recipe {args.recipe_id} on mission {res.get('mission_id')}")
            return 0
    finally:
        runtime.close()
        store.close()
    return 1


def cmd_approvals(args: argparse.Namespace) -> int:
    settings = _resolve_settings(args)
    store, runtime = _open_cli_runtime(settings)
    try:
        if args.action == "list":
            items = runtime.list_approvals(mission_id=args.mission, status=args.status, limit=100)
            payload = {
                "ok": True,
                "approvals": items,
                "count": len(items),
                "signature_enforced": runtime.identity.enforced,
            }
            if getattr(args, "as_json", False):
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(f"approvals ({len(items)}, signature_enforced={runtime.identity.enforced})")
                for a in items:
                    print(f"- {a['outbox_id']} [{a['status']}] {a['tool_name']} ({a['risk_level']})")
            return 0
        if args.action == "approve":
            res = runtime.approve_outbox(
                args.outbox_id,
                approved_by=args.actor,
                signature=args.token,
                auto_resume=not bool(args.no_resume),
                wait=True,
            )
            payload = {"ok": True, **res}
            if getattr(args, "as_json", False):
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(f"approved {args.outbox_id} by {args.actor}")
            return 0
        if args.action == "reject":
            res = runtime.reject_outbox(
                args.outbox_id,
                rejected_by=args.actor,
                reason=args.reason,
                signature=args.token,
            )
            payload = {"ok": True, **res}
            if getattr(args, "as_json", False):
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(f"rejected {args.outbox_id} by {args.actor}")
            return 0
    finally:
        runtime.close()
        store.close()
    return 1


DISPATCH = {
    "init": cmd_init,
    "config": cmd_config,
    "owners": cmd_owners,
    "backup": cmd_backup,
    "restore": cmd_restore,
    "preflight": cmd_preflight,
    "serve": cmd_serve,
    "service": cmd_service,
    "meta": cmd_meta,
    "doctor": cmd_doctor,
    "brief": cmd_brief,
    "ingest": cmd_ingest,
    "recipe": cmd_recipe,
    "approvals": cmd_approvals,
}


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    handler = cmd_console if args.command is None else DISPATCH.get(args.command)
    if handler is None:
        parser.error(f"unknown command {args.command!r}")
    try:
        return int(handler(args))
    except DaedalusError as error:
        if getattr(args, "as_json", False):
            print(
                json.dumps(
                    {
                        "ok": False,
                        "code": error.code,
                        "error": error.message,
                        "context": getattr(error, "context", {}),
                    },
                    ensure_ascii=False,
                )
            )
            return 1
        print(f"error: {error.message}", file=sys.stderr)
        context = getattr(error, "context", {})
        if context:
            print(f"       ({error.code}: {context})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
