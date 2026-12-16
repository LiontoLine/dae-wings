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
        print(f"error: {error.message}", file=sys.stderr)
        context = getattr(error, "context", {})
        if context:
            print(f"       ({error.code}: {context})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
