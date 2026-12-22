"""Embedded Android Python 3.12 runtime entry point for standalone Dae-Wings."""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
import urllib.request
from pathlib import Path

_LOCK = threading.Lock()
_SERVER = None
_THREAD = None
_PORT = 0


def _pick_loopback_port(preferred: int = 13475) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def start_embedded_server(workspace_dir: str, preferred_port: int = 13475) -> int:
    """Start the full isomorphic Dae-Wings FastAPI + Uvicorn server in-process on Android."""
    global _SERVER, _THREAD, _PORT

    with _LOCK:
        if _SERVER is not None and _THREAD is not None and _THREAD.is_alive() and _PORT > 0:
            return _PORT

        ws_path = Path(workspace_dir).expanduser().resolve()
        ws_path.mkdir(parents=True, exist_ok=True)
        os.environ["DAEDALUS_ANDROID_EMBEDDED"] = "1"
        os.environ.setdefault("HOME", str(ws_path.parent))

        try:
            import certifi

            ca_path = certifi.where()
            os.environ.setdefault("SSL_CERT_FILE", ca_path)
            os.environ.setdefault("REQUESTS_CA_BUNDLE", ca_path)
        except (ImportError, OSError):
            pass

        import uvicorn

        from daedalus.config import load_settings
        from daedalus.service.app import create_app

        port = _pick_loopback_port(preferred_port)
        settings = load_settings(
            workspace_root=str(ws_path),
            host="127.0.0.1",
            port=port,
        )
        app = create_app(settings)
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            loop="asyncio",
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(config)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        def _serve() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(server.serve())
            finally:
                loop.close()

        thread = threading.Thread(target=_serve, name="dae-wings-embedded", daemon=True)
        thread.start()

        deadline = time.monotonic() + 25.0
        health_url = f"http://127.0.0.1:{port}/healthz"
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(health_url, timeout=1.5) as resp:
                    if resp.status == 200:
                        _SERVER = server
                        _THREAD = thread
                        _PORT = port
                        return port
            except OSError as exc:
                last_err = exc
                time.sleep(0.2)
        raise RuntimeError(f"embedded Dae-Wings failed to become healthy on {health_url}: {last_err}")


def stop_embedded_server() -> None:
    global _SERVER, _THREAD, _PORT
    with _LOCK:
        if _SERVER is not None:
            _SERVER.should_exit = True
        if _THREAD is not None:
            _THREAD.join(timeout=5.0)
        _SERVER = None
        _THREAD = None
        _PORT = 0
