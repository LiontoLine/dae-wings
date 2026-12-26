"""An OpenAI-compatible chat client.

Works against any endpoint that speaks `/chat/completions` — OpenAI itself, DeepSeek,
vLLM, Ollama, LiteLLM's proxy — which is why Phase 1 can adopt a real model without
committing to a vendor.

Credential handling (Spec §8): the API key is resolved through the `SecretBroker` at
call time and never stored on the client, never logged, and every response body is
redacted before it is returned.
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from daedalus.errors import ModelResponseIncomplete
from daedalus.infrastructure.redact import StreamingRedactor, redact_text, register_secret_value
from daedalus.model.base import (
    Completion,
    Message,
    ModelError,
    ModelTimeout,
    ModelUnavailable,
    check_model_dispatch,
    parse_sse_events,
    remaining_deadline_sec,
    token_usage_details,
)
from daedalus.model.http_response import read_json_response, reported_usage
from daedalus.model.tls import create_tls_context, verification_failure

DEFAULT_BASE_URL = "https://api.openai.com/v1"


@dataclass
class OpenAICompatibleClient:
    """Minimal, dependency-free chat-completions client.

    Uses `urllib` rather than a model SDK. The TLS path can load the certifi CA
    data bundle when Python ships without default roots.
    """

    name: str = "openai-compatible"
    model: str = "gpt-4o-mini"
    base_url: str = DEFAULT_BASE_URL
    timeout_sec: int = 120
    api_key_resolver: Callable[[], str] | None = None
    default_headers: dict[str, str] = field(default_factory=dict)
    requests_made: int = 0

    def _api_key(self) -> str:
        if self.api_key_resolver is None:
            raise ModelError("no credential resolver configured; the API key must be supplied through the SecretBroker, not read directly")
        return self.api_key_resolver()

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
    ) -> Completion:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [message.to_payload() for message in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if response_format_json:
            body["response_format"] = {"type": "json_object"}

        key = self._api_key()
        if key:
            register_secret_value(key)
        clean_base = self.base_url.rstrip("/")
        target_url = clean_base if clean_base.endswith("/chat/completions") else f"{clean_base}/chat/completions"
        request = urllib.request.Request(
            url=target_url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
                **self.default_headers,
            },
            method="POST",
        )

        started = time.monotonic()
        rem = remaining_deadline_sec()
        if rem is not None and rem <= 0.0:
            raise ModelTimeout("模型调用已达到剩余墙钟期限", model=self.model)
        eff_timeout = float(self.timeout_sec) if rem is None else max(0.05, min(float(self.timeout_sec), rem))
        check_model_dispatch()
        try:
            options: dict[str, Any] = {"timeout": eff_timeout}
            if request.type == "https":
                options["context"] = create_tls_context()
            with urllib.request.urlopen(request, **options) as response:
                payload, recovered = read_json_response(response)
            if recovered and reported_usage(payload) is None:
                raise ModelError("incomplete HTTP framing without complete provider usage", transport_incomplete=True)
        except urllib.error.HTTPError as error:
            detail = redact_text(error.read().decode("utf-8", "replace"))[:800]
            if error.code in {408, 409, 429} or error.code >= 500:
                raise ModelUnavailable(
                    f"model endpoint returned HTTP {error.code}: {detail}",
                    status=error.code,
                ) from error
            raise ModelError(
                f"model endpoint rejected the request with HTTP {error.code}: {detail}",
                status=error.code,
            ) from error
        except TimeoutError as error:
            raise ModelTimeout(f"model call exceeded {eff_timeout}s", model=self.model) from error
        except urllib.error.URLError as error:
            reason = error.reason
            if isinstance(reason, ssl.SSLCertVerificationError) or (
                isinstance(reason, ssl.SSLError)
                and not isinstance(reason, (ssl.SSLEOFError, ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLZeroReturnError))
                and "timed out" not in str(reason).lower()
                and "eof" not in str(reason).lower()
            ):
                err = verification_failure()
                err.context["tls_verification_failed"] = True
                safe_cause = reason if (isinstance(reason, BaseException) and (not key or key not in str(reason))) else None
                raise err from safe_cause
            raise ModelUnavailable(f"model endpoint unreachable: {error.reason}") from error
        except ssl.SSLCertVerificationError as error:
            err = verification_failure()
            err.context["tls_verification_failed"] = True
            safe_cause = error if (not key or key not in str(error)) else None
            raise err from safe_cause
        except ssl.SSLError as error:
            if (
                not isinstance(error, (ssl.SSLEOFError, ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLZeroReturnError))
                and "timed out" not in str(error).lower()
                and "eof" not in str(error).lower()
            ):
                err = verification_failure()
                err.context["tls_verification_failed"] = True
                raise err from None
            raise ModelUnavailable(f"model endpoint TLS error: {error}") from error

        self.requests_made += 1
        latency_ms = int((time.monotonic() - started) * 1000)
        completion = self._parse(payload, latency_ms=latency_ms)
        completion.raw["http_framing_recovered"] = recovered
        return completion

    def complete_stream(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
        on_delta: Callable[[str], None] | None = None,
    ) -> Completion:
        """Stream `/chat/completions` over stdlib SSE with sliding-window redaction and JSON fallback."""
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [message.to_payload() for message in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True,
        }
        if response_format_json:
            body["response_format"] = {"type": "json_object"}

        key = self._api_key()
        if key:
            register_secret_value(key)
        clean_base = self.base_url.rstrip("/")
        target_url = clean_base if clean_base.endswith("/chat/completions") else f"{clean_base}/chat/completions"
        request = urllib.request.Request(
            url=target_url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "text/event-stream, application/json",
                "Authorization": f"Bearer {key}",
                **self.default_headers,
            },
            method="POST",
        )

        started = time.monotonic()
        rem = remaining_deadline_sec()
        if rem is not None and rem <= 0.0:
            raise ModelTimeout("模型调用已达到剩余墙钟期限", model=self.model)
        eff_timeout = float(self.timeout_sec) if rem is None else max(0.05, min(float(self.timeout_sec), rem))
        check_model_dispatch()

        redactor = StreamingRedactor()
        emitted_parts: list[str] = []
        model_name = self.model
        response_id = ""
        finish_reason = ""
        usage: dict[str, Any] = {}

        def _emit(text: str) -> None:
            if not text:
                return
            emitted_parts.append(text)
            if on_delta is not None:
                on_delta(text)

        try:
            options: dict[str, Any] = {"timeout": eff_timeout}
            if request.type == "https":
                options["context"] = create_tls_context()
            with urllib.request.urlopen(request, **options) as response:
                content_type = str(response.headers.get("Content-Type", "") or "").lower()
                if "text/event-stream" not in content_type:
                    payload, recovered = read_json_response(response)
                    if recovered and reported_usage(payload) is None:
                        raise ModelError("incomplete HTTP framing without complete provider usage", transport_incomplete=True)
                    self.requests_made += 1
                    latency_ms = int((time.monotonic() - started) * 1000)
                    completion = self._parse(payload, latency_ms=latency_ms)
                    completion.raw["http_framing_recovered"] = recovered
                    completion.raw["streamed"] = False
                    if completion.text:
                        _emit(completion.text)
                    return completion

                for frame in parse_sse_events(response):
                    check_model_dispatch()
                    rem_chunk = remaining_deadline_sec()
                    if rem_chunk is not None and rem_chunk <= 0.0:
                        raise ModelTimeout("模型流式调用已达到剩余墙钟期限", model=self.model)
                    raw_data = str(frame.get("data") or "").strip()
                    if not raw_data:
                        continue
                    try:
                        chunk = json.loads(raw_data)
                    except ValueError as err:
                        raise ModelError("model SSE frame contained invalid JSON") from err
                    if not isinstance(chunk, dict):
                        continue
                    if chunk.get("model"):
                        model_name = str(chunk["model"])
                    if chunk.get("id"):
                        response_id = str(chunk["id"])
                    if isinstance(chunk.get("usage"), dict):
                        usage = dict(chunk["usage"])
                    choices = chunk.get("choices") or []
                    if choices and isinstance(choices[0], dict):
                        c0 = choices[0]
                        if c0.get("finish_reason"):
                            finish_reason = str(c0["finish_reason"])
                        delta = c0.get("delta") or {}
                        piece = delta.get("content") if isinstance(delta, dict) else ""
                        if isinstance(piece, str) and piece:
                            safe_piece = redactor.feed(piece)
                            _emit(safe_piece)
        except urllib.error.HTTPError as error:
            detail = redact_text(error.read().decode("utf-8", "replace"))[:800]
            if error.code in {408, 409, 429} or error.code >= 500:
                raise ModelUnavailable(
                    f"model endpoint returned HTTP {error.code}: {detail}",
                    status=error.code,
                ) from error
            raise ModelError(
                f"model endpoint rejected the request with HTTP {error.code}: {detail}",
                status=error.code,
            ) from error
        except TimeoutError as error:
            raise ModelTimeout(f"model call exceeded {eff_timeout}s", model=self.model) from error
        except urllib.error.URLError as error:
            reason = error.reason
            if isinstance(reason, ssl.SSLCertVerificationError) or (
                isinstance(reason, ssl.SSLError)
                and not isinstance(reason, (ssl.SSLEOFError, ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLZeroReturnError))
                and "timed out" not in str(reason).lower()
                and "eof" not in str(reason).lower()
            ):
                err = verification_failure()
                err.context["tls_verification_failed"] = True
                safe_cause = reason if (isinstance(reason, BaseException) and (not key or key not in str(reason))) else None
                raise err from safe_cause
            raise ModelUnavailable(f"model endpoint unreachable: {error.reason}") from error
        except ssl.SSLCertVerificationError as error:
            err = verification_failure()
            err.context["tls_verification_failed"] = True
            safe_cause = error if (not key or key not in str(error)) else None
            raise err from safe_cause
        except ssl.SSLError as error:
            if (
                not isinstance(error, (ssl.SSLEOFError, ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLZeroReturnError))
                and "timed out" not in str(error).lower()
                and "eof" not in str(error).lower()
            ):
                err = verification_failure()
                err.context["tls_verification_failed"] = True
                raise err from None
            raise ModelUnavailable(f"model endpoint TLS error: {error}") from error

        _emit(redactor.flush())
        self.requests_made += 1
        latency_ms = int((time.monotonic() - started) * 1000)
        final_text = redact_text("".join(emitted_parts))
        known_usage = reported_usage({"usage": usage}) if usage else None
        if not final_text.strip() or finish_reason == "length":
            raise ModelResponseIncomplete(
                "model response has no complete visible answer",
                finish_reason="length" if finish_reason == "length" else "empty_text",
                usage=known_usage,
                model=model_name,
            )
        return Completion(
            text=final_text,
            model=model_name,
            prompt_tokens=known_usage["prompt_tokens"] if known_usage is not None else 0,
            completion_tokens=known_usage["completion_tokens"] if known_usage is not None else 0,
            latency_ms=latency_ms,
            stopped_reason=finish_reason,
            raw={
                "id": response_id,
                "finish_reason": finish_reason or None,
                "usage_reported": known_usage is not None,
                "usage": token_usage_details(usage),
                "streamed": True,
            },
        )

    def _parse(self, payload: dict[str, Any], *, latency_ms: int) -> Completion:
        known_usage = reported_usage(payload)
        if payload.get("usage") and known_usage is None:
            raise ModelError("model provider returned malformed token usage")
        try:
            choice = payload["choices"][0]
            text = choice["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as error:
            raise ModelError("unexpected model response shape", usage=known_usage) from error

        usage = payload.get("usage") or {}
        if not text.strip() or choice.get("finish_reason") == "length":
            raise ModelResponseIncomplete(
                "model response has no complete visible answer",
                finish_reason="length" if choice.get("finish_reason") == "length" else "empty_text",
                usage=known_usage,
                model=self.model,
            )
        return Completion(
            text=redact_text(text),
            model=str(payload.get("model", self.model)),
            prompt_tokens=known_usage["prompt_tokens"] if known_usage is not None else 0,
            completion_tokens=known_usage["completion_tokens"] if known_usage is not None else 0,
            latency_ms=latency_ms,
            stopped_reason=str(choice.get("finish_reason", "")),
            raw={
                "id": payload.get("id", ""),
                "finish_reason": choice.get("finish_reason"),
                "usage_reported": known_usage is not None,
                "usage": token_usage_details(usage),
            },
        )
