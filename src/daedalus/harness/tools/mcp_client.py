"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 client.

Supports stdio subprocess servers and egress-checked HTTP JSON-RPC endpoints
without adding third-party SDKs to Daedalus's trusted path. Every discovered
MCP tool registers into `ToolRegistry` with conservative defaults
(`EXTERNAL_MUTATING` risk, `produces_tainted_output=True`) so it passes through
the exact same policy, taint, and outbox pipeline as built-in tools.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Protocol

from daedalus.errors import DaedalusError
from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.process import _terminate
from daedalus.infrastructure.redact import redact_text
from daedalus.security.egress import check_egress


class McpError(DaedalusError):
    code = "mcp_error"


class McpTransport(Protocol):
    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]: ...

    def close(self) -> None: ...


class StdioMcpTransport:
    """Newline-delimited JSON-RPC 2.0 client over a bounded child subprocess (POSIX & Windows pipe safe)."""

    _MAX_RESPONSE_BYTES = 1_000_000
    _MAX_RX_QUEUE_ITEMS = 256
    _MAX_RX_QUEUE_BYTES = 4 * 1024 * 1024

    def __init__(
        self,
        command: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_sec: float = 15.0,
        max_rx_items: int | None = None,
        max_rx_bytes: int | None = None,
    ) -> None:
        if not command:
            raise McpError("stdio MCP server requires a non-empty command")
        self.command = list(command)
        self.cwd = cwd
        self.timeout_sec = max(0.5, float(timeout_sec))
        self._max_rx_items = max(1, min(int(max_rx_items or self._MAX_RX_QUEUE_ITEMS), self._MAX_RX_QUEUE_ITEMS))
        self._max_rx_bytes = max(1024, min(int(max_rx_bytes or self._MAX_RX_QUEUE_BYTES), self._MAX_RX_QUEUE_BYTES))
        self._next_id = 0
        # Pass only a minimal clean environment unless explicitly supplemented.
        safe_env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT", "COMSPEC") if k in os.environ}
        if env:
            safe_env.update(env)
        self._io_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._closed = False
        self._saturated = False
        self._rx_cond = threading.Condition()
        self._rx_buf: deque[bytes] = deque()
        self._rx_bytes = 0
        self._rx_terminal: tuple[str, Any] | None = None
        self._tx_queue: queue.Queue[tuple[bytes, threading.Event, list[BaseException]] | None] = queue.Queue()
        self._owns_session = os.name == "posix"
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=self.cwd,
                env=safe_env,
                bufsize=0,
                start_new_session=self._owns_session,
            )
        except PermissionError:
            self._owns_session = False
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=self.cwd,
                env=safe_env,
                bufsize=0,
                start_new_session=False,
            )
        # Dedicated daemon reader/writer threads work natively on POSIX & Windows anonymous pipes
        # without calling `select.select()` on non-socket file descriptors (`A-07`).
        self._reader_thread = threading.Thread(
            target=self._stdout_reader_loop,
            name="daedalus-mcp-stdio-rx",
            daemon=True,
        )
        self._writer_thread = threading.Thread(
            target=self._stdin_writer_loop,
            name="daedalus-mcp-stdio-tx",
            daemon=True,
        )
        self._reader_thread.start()
        self._writer_thread.start()

    @property
    def is_alive(self) -> bool:
        return (
            not self._closed
            and not self._saturated
            and self._rx_terminal is None
            and self._proc.poll() is None
        )

    def _set_rx_terminal(self, kind: str, payload: Any = None, *, clear_buffer: bool = False) -> None:
        with self._rx_cond:
            if clear_buffer:
                self._rx_buf.clear()
                self._rx_bytes = 0
            if self._rx_terminal is None or kind == "closed":
                self._rx_terminal = (kind, payload)
            self._rx_cond.notify_all()

    def _enqueue_rx_line(self, line_bytes: bytes) -> bool:
        with self._rx_cond:
            if self._closed or self._rx_terminal is not None:
                return False
            next_items = len(self._rx_buf) + 1
            next_bytes = self._rx_bytes + len(line_bytes)
            if next_items > self._max_rx_items or next_bytes > self._max_rx_bytes:
                # Fail closed on saturation: drop unread flood immediately to cap host RAM,
                # mark transport saturated, and let the reader abort the child subprocess.
                self._saturated = True
                self._rx_buf.clear()
                self._rx_bytes = 0
                self._rx_terminal = ("overflow", "stdio MCP receive buffer limit exceeded")
                self._rx_cond.notify_all()
                return False
            self._rx_buf.append(line_bytes)
            self._rx_bytes = next_bytes
            self._rx_cond.notify_all()
            return True

    def _abort_unhealthy_child(self) -> None:
        with suppress(Exception):
            _terminate(self._proc)
        for pipe in (self._proc.stdout, self._proc.stdin):
            if pipe is not None:
                with suppress(OSError, ValueError):
                    pipe.close()

    def _stdout_reader_loop(self) -> None:
        pipe = self._proc.stdout
        if pipe is None:
            self._set_rx_terminal("eof")
            return
        buf = bytearray()
        try:
            while not self._closed:
                chunk = pipe.read(65536)
                if not chunk:
                    if buf:
                        if len(buf) > self._MAX_RESPONSE_BYTES:
                            self._set_rx_terminal("oversize", clear_buffer=True)
                            self._abort_unhealthy_child()
                            return
                        if not self._enqueue_rx_line(bytes(buf)):
                            if self._saturated:
                                self._abort_unhealthy_child()
                            return
                        buf.clear()
                    self._set_rx_terminal("eof")
                    return
                buf.extend(chunk)
                while True:
                    nl = buf.find(b"\n")
                    if nl == -1:
                        break
                    line_bytes = bytes(buf[: nl + 1])
                    del buf[: nl + 1]
                    if len(line_bytes) > self._MAX_RESPONSE_BYTES:
                        self._set_rx_terminal("oversize", clear_buffer=True)
                        self._abort_unhealthy_child()
                        return
                    if not self._enqueue_rx_line(line_bytes):
                        if self._saturated:
                            self._abort_unhealthy_child()
                        return
                if len(buf) > self._MAX_RESPONSE_BYTES:
                    self._set_rx_terminal("oversize", clear_buffer=True)
                    self._abort_unhealthy_child()
                    return
        except (OSError, ValueError) as err:
            if self._closed:
                self._set_rx_terminal("closed", clear_buffer=True)
            elif not self._saturated:
                self._set_rx_terminal("error", str(err))

    def _stdin_writer_loop(self) -> None:
        pipe = self._proc.stdin
        while True:
            item = self._tx_queue.get()
            if item is None:
                return
            wire, done_evt, err_box = item
            try:
                if self._closed or self._saturated or pipe is None:
                    err_box.append(McpError("stdio MCP transport closed"))
                else:
                    view = memoryview(wire)
                    while view:
                        written = pipe.write(view)
                        if not written:
                            raise OSError("short zero-byte write on stdio MCP pipe")
                        view = view[written:]
                    with suppress(OSError, ValueError):
                        pipe.flush()
            except BaseException as err:  # noqa: BLE001
                err_box.append(err)
            finally:
                done_evt.set()

    def _remaining(self, deadline: float) -> float:
        if self._closed:
            raise McpError("stdio MCP transport closed")
        if self._saturated:
            raise McpError("stdio MCP receive buffer limit exceeded")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise McpError(f"stdio MCP request timed out after {self.timeout_sec}s")
        return remaining

    def _read_line_with_timeout(self, deadline: float) -> str:
        with self._rx_cond:
            while True:
                if self._rx_buf:
                    line_bytes = self._rx_buf.popleft()
                    self._rx_bytes = max(0, self._rx_bytes - len(line_bytes))
                    return line_bytes.decode("utf-8", errors="replace")
                if self._rx_terminal is not None:
                    kind, payload = self._rx_terminal
                    if kind == "closed":
                        raise McpError("stdio MCP transport closed")
                    if kind == "overflow":
                        raise McpError(str(payload or "stdio MCP receive buffer limit exceeded"))
                    if kind == "oversize":
                        raise McpError("stdio MCP response exceeded limit")
                    if kind == "eof":
                        raise McpError("stdio MCP server closed stdout unexpectedly")
                    raise McpError(f"stdio MCP read failed: {payload}")
                remaining = self._remaining(deadline)
                self._rx_cond.wait(timeout=min(remaining, 0.25))

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._io_lock:
            return self._request(method, params)

    def _request(self, method: str, params: dict[str, Any] | None) -> dict[str, Any]:
        if self._closed:
            raise McpError("stdio MCP transport closed")
        if self._saturated:
            raise McpError("stdio MCP receive buffer limit exceeded")
        if self._proc.poll() is not None:
            raise McpError(f"stdio MCP server already exited with code {self._proc.returncode}")
        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        wire = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        deadline = time.monotonic() + self.timeout_sec

        write_done = threading.Event()
        write_err: list[BaseException] = []
        self._tx_queue.put((wire, write_done, write_err))
        while not write_done.is_set():
            if write_done.wait(timeout=min(self._remaining(deadline), 0.25)):
                break
        if write_err:
            err = write_err[0]
            if isinstance(err, McpError):
                raise err
            raise McpError(f"stdio MCP write failed on {method}: {err}") from err

        # A stream of notifications must not extend the request deadline.
        while True:
            raw = self._read_line_with_timeout(deadline)
            try:
                message = json.loads(raw)
            except json.JSONDecodeError as error:
                raise McpError(f"invalid JSON from stdio MCP server: {error}") from error
            if not isinstance(message, dict) or message.get("id") != req_id:
                continue
            if "error" in message and message["error"] is not None:
                raise McpError(f"MCP server returned an error on {method}")
            result = message.get("result")
            return result if isinstance(result, dict) else {"value": result}

    def close(self) -> None:
        # Interrupt any in-flight request before joining reader/writer threads and closing pipes.
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            self._tx_queue.put(None)
            self._set_rx_terminal("closed", clear_buffer=True)
            try:
                _terminate(self._proc)
            finally:
                with self._io_lock:
                    for pipe in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                        if pipe is not None:
                            with suppress(OSError, ValueError):
                                pipe.close()
                self._reader_thread.join(timeout=1.0)
                self._writer_thread.join(timeout=1.0)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects so MCP HTTP calls cannot pivot to internal/SSRF targets."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP MCP {code} redirect refused by egress policy",
            headers,
            fp,
        )


def _open_no_redirect(req: urllib.request.Request, *, timeout: float):
    return urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=timeout)


class HttpMcpTransport:
    """Egress-checked JSON-RPC 2.0 client over HTTP POST using stdlib urllib."""

    def __init__(
        self,
        url: str,
        *,
        allowed_domains: Sequence[str],
        allow_loopback: bool = False,
        headers: Mapping[str, str] | None = None,
        timeout_sec: float = 15.0,
        max_response_bytes: int = 1_000_000,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._allowed_domains = tuple(allowed_domains)
        self._allow_loopback = allow_loopback
        self._dns_resolver = dns_resolver
        decision = check_egress(
            url,
            method="POST",
            allowed_domains=self._allowed_domains,
            allowed_methods=("POST",),
            allow_loopback=self._allow_loopback,
            resolve_dns=True,
            resolver=self._dns_resolver,
        )
        if not decision.allowed:
            raise McpError(f"HTTP MCP endpoint refused by egress policy: {decision.reason}")
        self.url = url
        self._closed = False
        self.headers = dict(headers or {})
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self._next_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        decision = check_egress(
            self.url,
            method="POST",
            allowed_domains=self._allowed_domains,
            allowed_methods=("POST",),
            allow_loopback=self._allow_loopback,
            resolve_dns=True,
            resolver=self._dns_resolver,
        )
        if not decision.allowed:
            raise McpError(f"HTTP MCP endpoint refused by egress policy: {decision.reason}")
        self._next_id += 1
        req_id = self._next_id
        body = json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}},
            ensure_ascii=False,
        ).encode("utf-8")
        req_headers = {"Content-Type": "application/json", **self.headers}
        req = urllib.request.Request(self.url, data=body, headers=req_headers, method="POST")
        if self._closed:
            raise McpError("HTTP MCP transport closed")
        try:
            with _open_no_redirect(req, timeout=self.timeout_sec) as resp:
                raw = resp.read(self.max_response_bytes + 1)
        except urllib.error.HTTPError as error:
            error.close()
            reason = "redirect refused" if 300 <= error.code < 400 else "request failed"
            raise McpError(f"HTTP MCP {error.code} {reason}") from None
        except OSError:
            raise McpError(f"HTTP MCP transport failed on {method}") from None
        if self._closed:
            raise McpError("HTTP MCP transport closed")
        if len(raw) > self.max_response_bytes:
            raise McpError(f"HTTP MCP response exceeded limit ({self.max_response_bytes} bytes)")
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise McpError(f"invalid JSON from HTTP MCP server: {error}") from error
        if not isinstance(message, dict) or message.get("id") != req_id:
            raise McpError("HTTP MCP response must match the request id")
        if "error" in message and message["error"] is not None:
            raise McpError(f"MCP server returned an error on {method}")
        result = message.get("result")
        return result if isinstance(result, dict) else {"value": result}

    def close(self) -> None:
        self._closed = True
        self.headers.clear()


@dataclass
class McpClient:
    """High-level MCP session wrapper (`initialize`, `tools/list`, `tools/call`)."""

    transport: McpTransport
    client_name: str = "daedalus-dots"
    client_version: str = "0.3.0"
    _initialized: bool = False

    def initialize(self) -> dict[str, Any]:
        result = self.transport.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": self.client_name, "version": self.client_version},
            },
        )
        self._initialized = True
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        if not self._initialized:
            self.initialize()
        result = self.transport.request("tools/list", {})
        tools = result.get("tools", [])
        return [t for t in tools if isinstance(t, dict) and t.get("name")]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self._initialized:
            self.initialize()
        return self.transport.request("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> None:
        self.transport.close()

    def __enter__(self) -> McpClient:
        try:
            self.initialize()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _format_mcp_content(result: dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            else:
                parts.append(json.dumps(item, ensure_ascii=False))
        return "\n".join(parts)
    if isinstance(content, str):
        return content
    return json.dumps(result, ensure_ascii=False, sort_keys=True)


def register_mcp_tools(
    registry: ToolRegistry,
    client: McpClient,
    *,
    server_name: str,
    default_risk: ActionRiskLevel = ActionRiskLevel.EXTERNAL_MUTATING,
    risk_overrides: Mapping[str, ActionRiskLevel] | None = None,
    tainted_output: bool = True,
) -> list[str]:
    """Discover tools from an MCP server and register them under `mcp.<server>.<tool>`."""
    overrides = dict(risk_overrides or {})
    registered: list[str] = []
    for raw_tool in client.list_tools():
        remote_name = str(raw_tool["name"]).strip()
        local_name = f"mcp.{server_name}.{remote_name}"
        risk = overrides.get(remote_name, default_risk)
        schema = raw_tool.get("inputSchema")
        spec = ToolSpec(
            name=local_name,
            description=str(raw_tool.get("description") or f"MCP tool {remote_name} on {server_name}"),
            risk_level=risk,
            input_schema=schema if isinstance(schema, dict) else {"type": "object"},
            produces_tainted_output=tainted_output,
            requires_network=False,
        )

        def _handler(
            arguments: dict[str, Any],
            *,
            _remote: str = remote_name,
            _local: str = local_name,
        ) -> ToolResult:
            resp = client.call_tool(_remote, arguments)
            is_error = bool(resp.get("isError", False))
            text = redact_text(_format_mcp_content(resp))
            return ToolResult(
                call_id="",
                tool_name=_local,
                ok=not is_error,
                output="" if is_error else text,
                error=text if is_error else "",
                tainted=tainted_output,
            )

        registry.register(spec, _handler, replace_existing=True)
        registered.append(local_name)
    return registered
