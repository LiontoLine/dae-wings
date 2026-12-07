"""Cross-platform launcher entry point for Dae-Wings desktop bundles."""

from __future__ import annotations

import argparse
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path


def _ensure_import_path() -> None:
    if getattr(sys, "frozen", False):
        return
    src_dir = Path(__file__).resolve().parents[1] / "src"
    if src_dir.is_dir() and str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))


def _ensure_stdio_streams() -> None:
    """Redirect None stdio streams (GUI windowed apps) to ~/.dae-wings/wings.log."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    log_dir = Path.home() / ".dae-wings"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_handle = open(log_dir / "wings.log", "a", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = log_handle
    if sys.stderr is None:
        sys.stderr = log_handle


def _open_browser_when_ready(url: str, health_url: str, timeout_sec: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                if resp.status == 200:
                    webbrowser.open(url)
                    return
        except OSError:
            time.sleep(0.25)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_smoke_test() -> int:
    """Boot the FastAPI console against an isolated temp workspace and probe key routes."""
    import uvicorn

    from daedalus.config import load_settings
    from daedalus.service.app import STATIC_DIR, TEMPLATES_DIR, create_app

    required = [
        TEMPLATES_DIR / "dots.html",
        STATIC_DIR / "dots.js",
        STATIC_DIR / "dots.css",
        STATIC_DIR / "manifest.json",
    ]
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise RuntimeError(f"missing static/template bundle assets: {missing}")

    port = _find_free_port()
    with tempfile.TemporaryDirectory(prefix="daewings-smoke-") as tmp_dir:
        workspace_root = Path(tmp_dir) / "workspace"
        settings = load_settings(
            workspace_root=str(workspace_root),
            host="127.0.0.1",
            port=port,
        )
        app = create_app(settings)
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 12.0
            last_error: Exception | None = None
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1.0) as resp:
                        if resp.status == 200:
                            break
                except OSError as exc:
                    last_error = exc
                    time.sleep(0.2)
            else:
                raise RuntimeError(f"smoke test server did not become healthy: {last_error}")

            for route in ("/healthz", "/wings", "/static/manifest.json", "/api/dots/mobile/status"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{route}", timeout=3.0) as resp:
                    body = resp.read()
                    if resp.status != 200 or not body:
                        raise RuntimeError(f"smoke check failed on {route}: status={resp.status}")
            print(f"smoke-test OK on 127.0.0.1:{port}")
            return 0
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


def main(argv: list[str] | None = None) -> int:
    _ensure_stdio_streams()
    _ensure_import_path()

    parser = argparse.ArgumentParser(description="Dae-Wings Desktop Launcher")
    parser.add_argument("--host", default=os.environ.get("DAEWINGS_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DAEWINGS_PORT", "13475")))
    parser.add_argument("--config", default=os.environ.get("DAEWINGS_CONFIG", ""))
    parser.add_argument(
        "--workspace",
        default=os.environ.get("DAEWINGS_WORKSPACE", str(Path.home() / ".dae-wings" / "workspace")),
    )
    parser.add_argument("--log-level", default="info")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    args = parser.parse_args(argv)

    if args.smoke_test:
        return _run_smoke_test()

    import uvicorn

    from daedalus.config import load_settings
    from daedalus.service.app import create_app

    default_cfg = Path.home() / ".dae-wings" / "daedalus.toml"
    config_path: str | None = args.config or (str(default_cfg) if default_cfg.is_file() else None)
    overrides: dict[str, object] = {"host": args.host, "port": args.port}
    if not config_path:
        ws_path = Path(args.workspace).expanduser().resolve()
        ws_path.mkdir(parents=True, exist_ok=True)
        overrides["workspace_root"] = str(ws_path)

    settings = load_settings(config_path, **overrides)
    app = create_app(settings)

    browse_host = "127.0.0.1" if settings.service.host in {"0.0.0.0", "::", ""} else settings.service.host
    console_url = f"http://{browse_host}:{settings.service.port}/wings"
    health_url = f"http://{browse_host}:{settings.service.port}/healthz"
    print(f"Dae-Wings starting at {console_url}")
    print(f"  workspace: {settings.workspace.root_path}")
    if settings.service.host == "0.0.0.0":
        print("  LAN/Tailscale bridge mode enabled (bind 0.0.0.0)")

    if not args.no_browser:
        threading.Thread(
            target=_open_browser_when_ready,
            args=(console_url, health_url),
            daemon=True,
        ).start()

    uvicorn.run(
        app,
        host=settings.service.host,
        port=settings.service.port,
        log_level=args.log_level,
        proxy_headers=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
