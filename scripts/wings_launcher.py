"""Cross-platform standalone native launcher entry point for Dae-Wings desktop apps."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any


def _ensure_import_path() -> None:
    if getattr(sys, "frozen", False):
        return
    src_dir = Path(__file__).resolve().parents[1] / "src"
    if src_dir.is_dir() and str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))


def _ensure_stdio_streams() -> None:
    """Redirect None stdio streams (windowed desktop bundles) to ~/.dae-wings/wings.log."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    log_dir = Path.home() / ".dae-wings"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_handle = open(log_dir / "wings.log", "a", encoding="utf-8")  # noqa: SIM115 (lives for process stdio)
    if sys.stdout is None:
        sys.stdout = log_handle
    if sys.stderr is None:
        sys.stderr = log_handle


def _pick_bind_port(host: str, preferred: int, *, strict: bool = False) -> int:
    bind_host = "127.0.0.1" if host in {"", "localhost"} else host
    if preferred > 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((bind_host, preferred))
                return preferred
            except OSError:
                if strict:
                    raise
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, 0))
        return int(sock.getsockname()[1])


def _wait_for_health(health_url: str, timeout_sec: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except OSError as exc:
            last_error = exc
            time.sleep(0.2)
    raise RuntimeError(f"local Dae-Wings server did not become healthy: {last_error}")


def _open_browser_when_ready(url: str, health_url: str, timeout_sec: float = 15.0) -> None:
    try:
        _wait_for_health(health_url, timeout_sec=timeout_sec)
        webbrowser.open(url)
    except (OSError, RuntimeError, webbrowser.Error):
        pass


def _default_http_post(url: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **headers}
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw) if raw.strip() else {"status": int(getattr(resp, "status", 200))}


class ActiveTrayController:
    """User-triggered-only desktop tray quick capture controller (zero background clipboard polling)."""

    def __init__(
        self,
        api_base_url: str,
        *,
        clipboard_reader: Callable[[], str] | None = None,
        http_post: Callable[[str, dict[str, Any], dict[str, str]], dict[str, Any]] | None = None,
        auth_headers: dict[str, str] | None = None,
    ) -> None:
        self.api_base_url = str(api_base_url or "").rstrip("/")
        self._clipboard_reader = clipboard_reader
        self._http_post = http_post or _default_http_post
        if auth_headers is not None:
            self._auth_headers = dict(auth_headers)
        else:
            env_token = os.environ.get("DAEWINGS_OPERATOR_TOKEN", "").strip()
            self._auth_headers = {"Authorization": f"Bearer {env_token}"} if env_token else {}

    def trigger_quick_capture(
        self,
        *,
        title: str = "Quick Capture",
        mission_id: str = "",
        tags: Sequence[str] = ("tray",),
        actor: str = "tray_active_capture",
    ) -> dict[str, Any]:
        """Read clipboard ONCE upon explicit user action and POST to `/api/dots/capture/clip`."""
        captured_text = self._clipboard_reader() if self._clipboard_reader is not None else ""
        payload: dict[str, Any] = {
            "url": "",
            "title": str(title or "Quick Capture"),
            "content": str(captured_text or ""),
            "mission_id": str(mission_id or ""),
            "tags": list(tags),
            "actor": str(actor or "tray_active_capture"),
        }
        target_url = f"{self.api_base_url}/api/dots/capture/clip"
        return self._http_post(target_url, payload, dict(self._auth_headers))


def _start_optional_tray(controller: ActiveTrayController, console_url: str) -> Any:
    """Soft-import pystray/PIL for optional tray icon; gracefully degrades when absent."""
    try:
        import pystray  # type: ignore[import-not-found]
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError:
        return None
    icon_img = Image.new("RGB", (16, 16), color=(36, 98, 235))
    menu = pystray.Menu(
        pystray.MenuItem("打开工作台", lambda _icon, _item: webbrowser.open(console_url)),
        pystray.MenuItem("主动快捕剪贴板", lambda _icon, _item: controller.trigger_quick_capture()),
    )
    icon = pystray.Icon("dae-wings", icon_img, "Dae-Wings", menu)
    threading.Thread(target=icon.run, daemon=True).start()
    return icon


def _run_smoke_test(*, check_webview: bool = False) -> int:
    """Boot the FastAPI console against an isolated temp workspace and probe key routes."""
    import uvicorn

    from daedalus.config import load_settings
    from daedalus.service.app import STATIC_DIR, TEMPLATES_DIR, create_app

    if check_webview:
        import webview  # noqa: F401

    required = [
        TEMPLATES_DIR / "dots.html",
        TEMPLATES_DIR / "nebula.html",
        STATIC_DIR / "dots.js",
        STATIC_DIR / "dots.css",
        STATIC_DIR / "nebula.js",
        STATIC_DIR / "manifest.json",
    ]
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise RuntimeError(f"missing static/template bundle assets: {missing}")

    port = _pick_bind_port("127.0.0.1", 0, strict=False)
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
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            _wait_for_health(f"http://127.0.0.1:{port}/healthz", timeout_sec=15.0)
            for route in (
                "/healthz",
                "/wings",
                "/wings/nebula",
                "/static/manifest.json",
                "/api/dots/mobile/status",
            ):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{route}", timeout=4.0) as resp:
                    body = resp.read()
                    if resp.status != 200 or not body:
                        raise RuntimeError(f"smoke check failed on {route}: status={resp.status}")
            print(f"smoke-test OK on 127.0.0.1:{port} (webview={check_webview})")
            return 0
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


def main(argv: list[str] | None = None) -> int:
    _ensure_stdio_streams()
    _ensure_import_path()

    parser = argparse.ArgumentParser(description="Dae-Wings Standalone Desktop App")
    parser.add_argument("--host", default=os.environ.get("DAEWINGS_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DAEWINGS_PORT", "13475")))
    parser.add_argument("--config", default=os.environ.get("DAEWINGS_CONFIG", ""))
    parser.add_argument(
        "--workspace",
        default=os.environ.get("DAEWINGS_WORKSPACE", str(Path.home() / ".dae-wings" / "workspace")),
    )
    parser.add_argument("--log-level", default="warning")
    parser.add_argument("--server", action="store_true", help="Run headless HTTP server without desktop window")
    parser.add_argument("--browser", action="store_true", help="Open external browser instead of native window")
    parser.add_argument("--no-browser", action="store_true", help="Do not open external browser in --browser mode")
    parser.add_argument("--strict-port", action="store_true", help="Fail if the requested port is busy")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--check-webview", action="store_true")
    parser.add_argument("--tray", action="store_true", help="Enable optional desktop tray (active capture only)")
    args = parser.parse_args(argv)

    if args.smoke_test:
        return _run_smoke_test(check_webview=args.check_webview)

    import uvicorn

    from daedalus.config import load_settings
    from daedalus.service.app import create_app

    strict_port = args.strict_port or args.server
    chosen_port = _pick_bind_port(args.host, args.port, strict=strict_port)

    default_cfg = Path.home() / ".dae-wings" / "daedalus.toml"
    config_path: str | None = args.config or (str(default_cfg) if default_cfg.is_file() else None)
    overrides: dict[str, object] = {"host": args.host, "port": chosen_port}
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

    if args.tray:
        tray_base = f"http://{browse_host}:{settings.service.port}"
        tray_ctrl = ActiveTrayController(tray_base)
        if _start_optional_tray(tray_ctrl, console_url) is None:
            print("optional tray dependencies (pystray/Pillow) unavailable; continuing without tray")

    # Explicit headless or browser mode
    if args.server or args.browser or args.no_browser:
        if args.browser and not args.no_browser:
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

    # Default standalone native OS desktop window mode via pywebview
    config = uvicorn.Config(
        app,
        host=settings.service.host,
        port=settings.service.port,
        log_level=args.log_level,
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    try:
        _wait_for_health(health_url, timeout_sec=15.0)
        try:
            import webview

            webview.create_window(
                "Dae-Wings",
                console_url,
                width=1360,
                height=860,
                min_size=(420, 640),
                text_select=True,
            )
            webview.start()
        except (ImportError, OSError, RuntimeError) as gui_err:
            print(f"native window unavailable ({gui_err}); falling back to browser/server mode")
            with contextlib.suppress(OSError, webbrowser.Error):
                webbrowser.open(console_url)
            server_thread.join()
    finally:
        server.should_exit = True
        server_thread.join(timeout=5.0)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
