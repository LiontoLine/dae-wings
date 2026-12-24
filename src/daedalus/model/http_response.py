"""Bounded JSON reads without replaying a possibly charged HTTP request."""

from __future__ import annotations

import json
import socket
import threading
from contextlib import suppress
from http.client import IncompleteRead

from daedalus.model.base import ModelError, ModelTimeout, remaining_deadline_sec, token_usage_details

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_DEADLINE_CHUNK_BYTES = 16384


def _extract_response_socket(response):
    candidates = [getattr(response, "_sock", None)]
    fp = getattr(response, "fp", None)
    if fp is not None:
        candidates.append(getattr(fp, "_sock", None))
        raw = getattr(fp, "raw", None)
        if raw is not None:
            candidates.append(getattr(raw, "_sock", None))
    for sock in candidates:
        if sock is not None:
            return sock
    return None


def _tighten_response_socket_timeout(response, timeout_sec: float) -> None:
    """Clamp the underlying HTTP response socket timeout to remaining wall-clock budget."""
    clamped = max(0.05, float(timeout_sec))
    sock = _extract_response_socket(response)
    settimeout = getattr(sock, "settimeout", None)
    if callable(settimeout):
        with suppress(OSError, AttributeError, ValueError):
            settimeout(clamped)


def read_json_response(response):
    recovered = False
    rem = remaining_deadline_sec()
    if rem is None:
        try:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        except IncompleteRead as error:
            # A missing chunk terminator can accompany an otherwise complete JSON body.
            # Never concatenate another request or expose partial response content.
            raw, recovered = error.partial, True
    else:
        if rem <= 0.0:
            with suppress(Exception):
                response.close()
            raise ModelTimeout("模型响应读取已达到剩余墙钟期限")
        deadline_fired = threading.Event()

        def _force_abort_on_deadline() -> None:
            deadline_fired.set()
            sock = _extract_response_socket(response)
            if sock is not None:
                with suppress(Exception):
                    sock.shutdown(socket.SHUT_RDWR)
                with suppress(Exception):
                    sock.close()
            with suppress(Exception):
                response.close()

        watchdog = threading.Timer(max(0.05, rem), _force_abort_on_deadline)
        watchdog.daemon = True
        watchdog.start()
        chunks = bytearray()
        try:
            while True:
                rem = remaining_deadline_sec()
                if deadline_fired.is_set() or (rem is not None and rem <= 0.0):
                    with suppress(Exception):
                        response.close()
                    raise ModelTimeout("模型响应流式读取已达到剩余墙钟期限")
                if rem is not None:
                    _tighten_response_socket_timeout(response, rem)
                to_read = min(_DEADLINE_CHUNK_BYTES, MAX_RESPONSE_BYTES + 1 - len(chunks))
                try:
                    chunk = response.read(to_read)
                except (TimeoutError, OSError, ValueError):
                    if deadline_fired.is_set() or (remaining_deadline_sec() or 0.0) <= 0.0:
                        with suppress(Exception):
                            response.close()
                        raise ModelTimeout("模型响应流式读取超时") from None
                    raise
                except IncompleteRead as error:
                    if deadline_fired.is_set() or (remaining_deadline_sec() or 0.0) <= 0.0:
                        with suppress(Exception):
                            response.close()
                        raise ModelTimeout("模型响应流式读取超时") from None
                    if error.partial:
                        chunks.extend(error.partial)
                    recovered = True
                    break
                if deadline_fired.is_set():
                    with suppress(Exception):
                        response.close()
                    raise ModelTimeout("模型响应流式读取已达到剩余墙钟期限")
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) > MAX_RESPONSE_BYTES:
                    raise ModelError("model response exceeds the size limit")
            raw = bytes(chunks)
        finally:
            watchdog.cancel()
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ModelError("model response exceeds the size limit")
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("not an object")
    except (ValueError, UnicodeError):
        raise ModelError(
            "model HTTP response ended without a complete JSON object",
            transport_incomplete=recovered,
        ) from None
    return payload, recovered


def reported_usage(payload, api_format="openai_chat"):
    """Only complete, nonnegative integer counters qualify as known usage."""
    usage = payload.get("usageMetadata" if api_format == "gemini" else "usage")
    if not isinstance(usage, dict):
        return None
    keys = {
        "openai_chat": ("prompt_tokens", "completion_tokens"),
        "openai_responses": ("input_tokens", "output_tokens"),
        "anthropic": ("input_tokens", "output_tokens"),
        "gemini": ("promptTokenCount", "candidatesTokenCount"),
    }[api_format]
    if any(type(usage.get(key)) is not int or usage[key] < 0 for key in keys):
        return None
    extra = ("cache_creation_input_tokens", "cache_read_input_tokens") if api_format == "anthropic" else ()
    output_extra = ("thoughtsTokenCount",) if api_format == "gemini" else ()
    if any(type(usage.get(key, 0)) is not int or usage.get(key, 0) < 0 for key in (*extra, *output_extra)):
        return None
    return {
        **token_usage_details(usage),
        "prompt_tokens": usage[keys[0]] + sum(usage.get(key, 0) for key in extra),
        "completion_tokens": usage[keys[1]] + sum(usage.get(key, 0) for key in output_extra),
    }
