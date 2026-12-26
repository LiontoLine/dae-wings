"""Text-generation HTTP adapters, using only the standard library.

All protocols return the same Completion contract. Native thinking/tool blocks
are never treated as candidate code. Credentials are resolved at call time.
"""

from __future__ import annotations

import email.utils
import http.client
import json
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC
from typing import Any

from daedalus.errors import ModelBudgetExceeded, ModelResponseIncomplete
from daedalus.infrastructure.redact import StreamingRedactor, redact_text, register_secret_value
from daedalus.model import tls as _model_tls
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
from daedalus.model.openai_compatible import OpenAICompatibleClient
from daedalus.model.tls import (
    ModelTLSConfigurationError,
    ModelTLSVerificationError,
    create_tls_context,
    verification_failure,
)

_ORIG_CREATE_TLS_CONTEXT = create_tls_context

FORMATS = ("openai_chat", "openai_responses", "anthropic", "gemini")
OPTION_KEYS = {"send_temperature", "send_json_mode", "token_limit_field", "extra_body", "auth_mode"}
EXTRA_KEYS = {
    "thinking",
    "reasoning",
    "reasoning_effort",
    "enable_thinking",
    "top_p",
    "top_k",
    "chat_template_kwargs",
    "enable_enhancement",
    "thinking_config",
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_options(api_format: str, options: dict | None) -> dict:
    if api_format not in FORMATS:
        raise ModelError("不支持的模型协议，请选择 Chat Completions、Responses、Claude 或 Gemini")
    if options is not None and not isinstance(options, dict):
        raise ModelError("模型兼容选项必须是 JSON 对象")
    result = dict(options or {})
    if set(result) - OPTION_KEYS:
        raise ModelError("模型兼容选项包含不支持的字段")
    for key in ("send_temperature", "send_json_mode"):
        if key in result and not isinstance(result[key], bool):
            raise ModelError("温度与 JSON 模式开关必须为布尔值")
    if result.get("token_limit_field", "max_tokens") not in {"max_tokens", "max_completion_tokens"}:
        raise ModelError("Token 上限字段只支持 max_tokens 或 max_completion_tokens")
    if result.get("auth_mode", "bearer") not in {
        "bearer",
        "api-key",
        "x-api-key",
        "google-api-key",
    }:
        raise ModelError("不支持的鉴权方式")
    extra = result.get("extra_body", {})
    if not isinstance(extra, dict) or set(extra) - EXTRA_KEYS:
        raise ModelError("额外参数只接受生成与思考选项，不能修改消息、鉴权或工具权限")
    if api_format == "gemini":
        if set(extra) - {"top_p", "top_k", "thinking_config"}:
            raise ModelError("Gemini 原生协议的额外参数仅支持 top_p、top_k、thinking_config")
        thinking = extra.get("thinking_config", {})
        if not isinstance(thinking, dict) or set(thinking) - {
            "thinkingBudget",
            "thinkingLevel",
            "includeThoughts",
        }:
            raise ModelError("thinking_config 需要使用 Gemini 原生思考参数")
    elif "thinking_config" in extra:
        raise ModelError("thinking_config 仅用于 Gemini 原生协议")
    from daedalus.security.outbound import assert_outbound_clean

    try:
        encoded = json.dumps(result, allow_nan=False)
        if len(encoded) > 12000:
            raise ValueError("too large")
        assert_outbound_clean(encoded, where="model compatibility options")
    except Exception as error:  # Never repeat secret-bearing input.
        raise ModelError("模型兼容选项不是有效的非敏感 JSON") from error
    return result


def normalize_base_url(base_url: str, api_format: str) -> str:
    value = base_url.strip().rstrip("/")
    for suffix in ("/chat/completions", "/responses", "/messages"):
        if value.endswith(suffix):
            value = value[: -len(suffix)]
            break
    # Users often paste the full native Gemini endpoint.
    if api_format == "gemini" and "/models/" in value:
        value = value.split("/models/", 1)[0]
    return value


_RETRYABLE_HTTP_STATUSES = frozenset({408, 409, 429, 500, 502, 503, 504})
_NO_FAILOVER_HTTP_STATUSES = frozenset({400, 413, 422})


def _extract_retry_after_header(error: urllib.error.HTTPError) -> str | None:
    headers = getattr(error, "headers", None)
    if headers is None:
        return None
    if hasattr(headers, "items"):
        for k, v in headers.items():
            if str(k).strip().lower() == "retry-after":
                return str(v).strip()
    if hasattr(headers, "get"):
        val = headers.get("Retry-After") or headers.get("retry-after")
        if val is not None:
            return str(val).strip()
    return None


def parse_retry_after_seconds(raw: str | None, *, now_ts: float | None = None) -> float | None:
    """Parse HTTP `Retry-After` header (delta-seconds or RFC 7231 HTTP-date)."""
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        secs = float(text)
    except ValueError:
        secs = None
    if secs is not None:
        if secs != secs or secs in (float("inf"), float("-inf")):  # NaN / inf guard
            return None
        return max(0.0, secs)
    try:
        dt = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    ref = time.time() if now_ts is None else float(now_ts)
    return max(0.0, dt.timestamp() - ref)


_TRANSIENT_SSL_ERRORS = (ssl.SSLEOFError, ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLZeroReturnError)
_TLS_FAIL_CLOSED_TOKENS = (
    "certificate_verify_failed",
    "certificate verify failed",
    "cert verify failed",
    "self-signed certificate",
    "self signed certificate",
    "hostname mismatch",
    "doesn't match",
    "unknown ca",
    "unknown_ca",
    "bad_certificate",
    "certificate_expired",
    "certificate has expired",
    "certificate_revoked",
    "unable to verify the first certificate",
    "unable to get local issuer certificate",
    "wrong_version_number",
    "wrong version number",
    "tlsv1_alert",
    "tlsv1 alert",
    "sslv3_alert",
    "sslv3 alert",
    "handshake failure",
    "handshake_failure",
    "tls verification",
    "tls handshake",
    "ssl certificate",
    "sslcertverificationerror",
    "cert_verify_failed",
    "bad cert",
    "untrusted certificate",
    "tls 证书校验失败",
    "证书链校验失败",
)


def _is_tls_verification_error(error: BaseException) -> bool:
    queue: list[object] = [error]
    seen: set[int] = set()
    while queue:
        cur = queue.pop(0)
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, (ssl.SSLCertVerificationError, ModelTLSVerificationError, ModelTLSConfigurationError)):
            return True
        ctx = getattr(cur, "context", None)
        if isinstance(ctx, dict) and ctx.get("tls_verification_failed") is True:
            return True
        if getattr(cur, "code", "") in {"model_tls_verification_failed", "model_tls_configuration_error"}:
            return True
        if isinstance(cur, ssl.SSLError) and not isinstance(cur, _TRANSIENT_SSL_ERRORS):
            msg_s = str(cur).lower()
            if "timed out" not in msg_s and "eof" not in msg_s:
                return True
        msg_lower = str(cur).lower()
        if any(tok in msg_lower for tok in _TLS_FAIL_CLOSED_TOKENS):
            return True
        if isinstance(cur, urllib.error.URLError) and getattr(cur, "reason", None) is not None:
            queue.append(cur.reason)
        if isinstance(cur, BaseException):
            if cur.__cause__ is not None:
                queue.append(cur.__cause__)
            if cur.__context__ is not None:
                queue.append(cur.__context__)
    return False


@dataclass
class MultiProviderClient(OpenAICompatibleClient):
    api_format: str = "openai_chat"
    request_options: dict = field(default_factory=dict)
    retrieval_profile: str = "configured"
    inference_profile: str = "configured"
    max_retries: int = 3
    base_backoff_sec: float = 0.5
    max_backoff_sec: float = 15.0
    sleep_fn: Callable[[float], None] = time.sleep
    fallback_clients: tuple[MultiProviderClient, ...] = ()
    jitter_fn: Callable[[], float] | None = None
    transport_opener: Callable[[urllib.request.Request, float], Any] | None = None

    def _compute_backoff_delay(self, attempt: int, retry_after_raw: str | None = None) -> float:
        cap = max(0.0, float(self.max_backoff_sec))
        parsed_ra = parse_retry_after_seconds(retry_after_raw)
        if parsed_ra is not None:
            return min(cap, max(0.0, parsed_ra))
        base = max(0.0, float(self.base_backoff_sec))
        exp_delay = min(cap, base * (2**attempt))
        if exp_delay <= 0.0:
            return 0.0
        jitter = self.jitter_fn() if callable(self.jitter_fn) else random.random()
        clamped_jitter = min(1.0, max(0.0, float(jitter)))
        return min(cap, exp_delay * (1.0 + 0.25 * clamped_jitter))

    @staticmethod
    def _is_retryable_status(status_code: int) -> bool:
        return status_code in _RETRYABLE_HTTP_STATUSES or 500 <= status_code <= 599

    @staticmethod
    def _should_failover(error: Exception) -> bool:
        if isinstance(error, ModelBudgetExceeded):
            return False
        if _is_tls_verification_error(error):
            return False
        status = getattr(error, "context", {}).get("status")
        if status in _NO_FAILOVER_HTTP_STATUSES:
            return False
        return isinstance(error, (ModelUnavailable, ModelTimeout)) or (
            isinstance(error, ModelError) and status in {401, 403, 404}
        )

    def for_profile(self, profile: str):
        """Derive request-only settings; endpoint, credential resolver and saved data stay bound."""
        if profile == "configured":
            return self
        if profile != "bounded_json":
            raise ModelError("unknown inference profile")
        host = (urllib.parse.urlparse(self.base_url).hostname or "").lower()
        if self.api_format != "openai_chat" or host != "api.deepseek.com":
            raise ModelError("bounded_json is supported only for official DeepSeek Chat")
        options = dict(self.request_options)
        extra = dict(options.get("extra_body", {}))
        extra.pop("reasoning_effort", None)
        extra["thinking"] = {"type": "disabled"}
        options["extra_body"] = extra
        return replace(self, request_options=options, inference_profile="deepseek_bounded_json")

    def for_task(self, purpose: str):
        """Short structured actions use a visible-answer budget; explicit user settings win."""
        if purpose not in {
            "structured_edit",
            "structured_review",
            "structured_plan",
            "structured_questions",
        }:
            return self
        extra = self.request_options.get("extra_body", {})
        if any(key in extra or key in self.request_options for key in ("thinking", "reasoning_effort", "reasoning")):
            return self
        try:
            return self.for_profile("bounded_json")
        except ModelError:
            return self

    def for_retrieval(self):
        """512-token tool decisions need visible JSON, rather than a reasoning budget.

        Only the official DeepSeek Chat endpoint has this documented override. A derived
        client retains the broker, endpoint and model; normal planning/coding is unchanged.
        """
        host = (urllib.parse.urlparse(self.base_url).hostname or "").lower()
        if self.api_format != "openai_chat" or host != "api.deepseek.com":
            return self
        options = dict(self.request_options)
        options["extra_body"] = {
            **options.get("extra_body", {}),
            "thinking": {"type": "disabled"},
            "reasoning_effort": "none",
        }
        return replace(self, request_options=options, retrieval_profile="deepseek_bounded_json_nonthinking")

    @staticmethod
    def _open(request, *, timeout):
        ctx_factory = _model_tls.create_tls_context if create_tls_context is _ORIG_CREATE_TLS_CONTEXT else create_tls_context
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if request.type == "https":
            handlers.append(urllib.request.HTTPSHandler(context=ctx_factory()))
        return urllib.request.build_opener(*handlers).open(request, timeout=timeout)

    def _effective_timeout_sec(self) -> float:
        rem = remaining_deadline_sec()
        if rem is None:
            return float(self.timeout_sec)
        if rem <= 0.0:
            raise ModelTimeout("模型调用已达到剩余墙钟期限")
        return max(0.05, min(float(self.timeout_sec), rem))

    def _sleep_within_deadline(self, delay: float) -> None:
        rem = remaining_deadline_sec()
        if rem is not None and (rem <= 0.0 or delay >= rem):
            raise ModelTimeout("模型退避等待将超出剩余墙钟期限")
        self.sleep_fn(delay)
        rem_after = remaining_deadline_sec()
        if rem_after is not None and rem_after <= 0.0:
            raise ModelTimeout("模型退避等待后已达到剩余墙钟期限")

    def _json(self, suffix: str, body: dict | None = None):
        key = self._api_key()
        if key:
            register_secret_value(key)

        def safe(value):
            text = str(value)
            if key:
                text = text.replace(key, "[REDACTED]")
            return redact_text(text)

        headers = {"Content-Type": "application/json"}
        if self.api_format == "anthropic":
            headers.update({"anthropic-version": "2023-06-01", "x-api-key": key})
        elif self.api_format == "gemini":
            headers["x-goog-api-key"] = key
        elif key:
            headers["Authorization"] = f"Bearer {key}"
        auth_mode = self.request_options.get("auth_mode")
        if auth_mode:
            for name in ("Authorization", "x-api-key", "x-goog-api-key", "api-key"):
                headers.pop(name, None)
            header = {
                "bearer": "Authorization",
                "api-key": "api-key",
                "x-api-key": "x-api-key",
                "google-api-key": "x-goog-api-key",
            }[auth_mode]
            if key:
                headers[header] = f"Bearer {key}" if auth_mode == "bearer" else key

        encoded_body = json.dumps(body, allow_nan=False).encode() if body is not None else None
        target_url = normalize_base_url(self.base_url, self.api_format) + suffix
        retries_allowed = max(0, int(self.max_retries))

        def safe_tls_cause(error: BaseException) -> BaseException | None:
            cause = getattr(error, "reason", None) if isinstance(error, urllib.error.URLError) else error
            if not isinstance(cause, BaseException):
                return None
            if key and key in str(cause):
                return None
            return cause

        for attempt in range(retries_allowed + 1):
            req_timeout = self._effective_timeout_sec()
            check_model_dispatch()
            request = urllib.request.Request(
                target_url,
                data=encoded_body,
                headers=headers,
                method="POST" if body is not None else "GET",
            )
            try:
                opener_resp = (
                    self.transport_opener(request, req_timeout)
                    if self.transport_opener is not None
                    else self._open(request, timeout=req_timeout)
                )
                with opener_resp as response:
                    payload, recovered = read_json_response(response)
                if recovered and reported_usage(payload, self.api_format) is None:
                    raise ModelError("incomplete HTTP framing without complete provider usage", transport_incomplete=True)
                self.requests_made += 1
                return payload, safe, recovered
            except urllib.error.HTTPError as error:
                # A provider can echo request content or another channel's credentials.
                # Never propagate its error body, even when this is the last fallback.
                with error:
                    code = int(error.code)
                    ra_raw = _extract_retry_after_header(error) if code in {429, 503} else None
                is_retryable = self._is_retryable_status(code)
                if is_retryable and attempt < retries_allowed:
                    delay = self._compute_backoff_delay(attempt, ra_raw)
                    self._sleep_within_deadline(delay)
                    continue
                kind = ModelUnavailable if is_retryable else ModelError
                raise kind(f"模型接口 HTTP {code}", status=code) from None
            except (TimeoutError, ModelTimeout):
                rem = remaining_deadline_sec()
                if rem is not None and rem <= 0.0:
                    raise ModelTimeout("模型调用已达到剩余墙钟期限") from None
                if attempt < retries_allowed:
                    delay = self._compute_backoff_delay(attempt)
                    self._sleep_within_deadline(delay)
                    continue
                raise ModelTimeout(f"模型调用超过 {self.timeout_sec} 秒") from None
            except ssl.SSLCertVerificationError as error:
                err = verification_failure()
                err.context["tls_verification_failed"] = True
                raise err from safe_tls_cause(error)
            except ssl.SSLError as error:
                if _is_tls_verification_error(error):
                    err = verification_failure()
                    err.context["tls_verification_failed"] = True
                    raise err from safe_tls_cause(error)
                if attempt < retries_allowed:
                    delay = self._compute_backoff_delay(attempt)
                    self._sleep_within_deadline(delay)
                    continue
                raise ModelUnavailable("模型接口 TLS 连接异常") from None
            except urllib.error.URLError as error:
                if _is_tls_verification_error(error):
                    err = verification_failure()
                    err.context["tls_verification_failed"] = True
                    raise err from safe_tls_cause(error)
                if attempt < retries_allowed:
                    delay = self._compute_backoff_delay(attempt)
                    self._sleep_within_deadline(delay)
                    continue
                raise ModelUnavailable("模型接口不可达") from None
            except (http.client.HTTPException, ConnectionError) as error:
                if _is_tls_verification_error(error):
                    err = verification_failure()
                    err.context["tls_verification_failed"] = True
                    raise err from safe_tls_cause(error)
                if attempt < retries_allowed:
                    delay = self._compute_backoff_delay(attempt)
                    self._sleep_within_deadline(delay)
                    continue
                raise ModelUnavailable("模型接口连接中断") from None
            except (ValueError, UnicodeError):
                raise ModelError("模型接口返回了无法解析的 JSON，请检查 API 地址与协议") from None

        raise ModelUnavailable("模型接口重试次数耗尽")

    def complete(
        self,
        messages: list[Message],
        *,
        temperature=0.0,
        max_tokens=4096,
        response_format_json=False,
        _visited: frozenset[int] = frozenset(),
    ):
        visited = _visited | {id(self)}
        try:
            return self._complete_once(
                messages,
                temperature=temperature,
                max_tokens=max_tokens,
                response_format_json=response_format_json,
            )
        except (ModelUnavailable, ModelTimeout, ModelError) as primary_error:
            if not self.fallback_clients or not self._should_failover(primary_error):
                raise
            last_error: Exception = primary_error
            for fb in self.fallback_clients:
                rem = remaining_deadline_sec()
                if rem is not None and rem <= 0.0:
                    raise ModelTimeout("主备切换前已达到剩余墙钟期限") from None
                if id(fb) in visited:
                    continue
                try:
                    if isinstance(fb, MultiProviderClient):
                        comp = fb.complete(
                            messages,
                            temperature=temperature,
                            max_tokens=max_tokens,
                            response_format_json=response_format_json,
                            _visited=visited,
                        )
                    else:
                        comp = fb.complete(
                            messages,
                            temperature=temperature,
                            max_tokens=max_tokens,
                            response_format_json=response_format_json,
                        )
                    raw_meta = dict(comp.raw)
                    raw_meta["failover_used"] = True
                    raw_meta["failover_from"] = self.name
                    raw_meta["failover_to"] = getattr(fb, "name", fb.model)
                    return replace(comp, raw=raw_meta)
                except (ModelUnavailable, ModelTimeout, ModelError) as fb_error:
                    if not self._should_failover(fb_error):
                        raise
                    last_error = fb_error
            raise last_error from None

    def complete_stream(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
        on_delta: Callable[[str], None] | None = None,
    ) -> Completion:
        """Stream completion via stdlib SSE with sliding-window redaction and JSON fallback."""
        key = self._api_key()
        if key:
            register_secret_value(key)

        if self.api_format != "openai_chat":
            comp = self.complete(
                messages,
                temperature=temperature,
                max_tokens=max_tokens,
                response_format_json=response_format_json,
            )
            if on_delta is not None and comp.text:
                on_delta(comp.text)
            raw_meta = dict(comp.raw)
            raw_meta.setdefault("streamed", False)
            return replace(comp, raw=raw_meta)

        options = validate_options(self.api_format, self.request_options)
        extra = options.get("extra_body", {})
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [m.to_payload() for m in messages],
            options.get("token_limit_field", "max_tokens"): max_tokens,
            "stream": True,
            **extra,
        }
        if options.get("send_temperature", True):
            body["temperature"] = temperature
        if response_format_json and options.get("send_json_mode", True):
            body["response_format"] = {"type": "json_object"}

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json",
        }
        if key:
            headers["Authorization"] = f"Bearer {key}"
        auth_mode = self.request_options.get("auth_mode")
        if auth_mode:
            headers.pop("Authorization", None)
            header = {
                "bearer": "Authorization",
                "api-key": "api-key",
                "x-api-key": "x-api-key",
                "google-api-key": "x-goog-api-key",
            }[auth_mode]
            if key:
                headers[header] = f"Bearer {key}" if auth_mode == "bearer" else key

        target_url = normalize_base_url(self.base_url, self.api_format) + "/chat/completions"
        req_timeout = self._effective_timeout_sec()
        check_model_dispatch()
        started = time.monotonic()
        request = urllib.request.Request(
            target_url,
            data=json.dumps(body, allow_nan=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        redactor = StreamingRedactor()
        emitted: list[str] = []
        model_name = self.model
        response_id = ""
        finish_reason = ""
        usage: dict[str, Any] = {}

        def _emit(piece: str) -> None:
            if not piece:
                return
            emitted.append(piece)
            if on_delta is not None:
                on_delta(piece)

        try:
            opener_resp = (
                self.transport_opener(request, req_timeout)
                if self.transport_opener is not None
                else self._open(request, timeout=req_timeout)
            )
            with opener_resp as response:
                content_type = str(response.headers.get("Content-Type", "") or "").lower()
                if "text/event-stream" not in content_type:
                    payload, recovered = read_json_response(response)
                    if recovered and reported_usage(payload, self.api_format) is None:
                        raise ModelError("incomplete HTTP framing without complete provider usage", transport_incomplete=True)
                    self.requests_made += 1
                    comp = self._parse_openai_chat_json(payload, latency_ms=int((time.monotonic() - started) * 1000))
                    if on_delta is not None and comp.text:
                        on_delta(comp.text)
                    raw_meta = dict(comp.raw)
                    raw_meta["http_framing_recovered"] = recovered
                    raw_meta["streamed"] = False
                    return replace(comp, raw=raw_meta)

                for frame in parse_sse_events(response):
                    check_model_dispatch()
                    rem = remaining_deadline_sec()
                    if rem is not None and rem <= 0.0:
                        raise ModelTimeout("模型流式调用已达到剩余墙钟期限")
                    raw_data = str(frame.get("data") or "").strip()
                    if not raw_data:
                        continue
                    try:
                        chunk = json.loads(raw_data)
                    except ValueError:
                        raise ModelError("模型流式 SSE 帧包含非法 JSON") from None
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
                            _emit(redactor.feed(piece))
        except urllib.error.HTTPError as error:
            with error:
                code = int(error.code)
            raise (ModelUnavailable if self._is_retryable_status(code) else ModelError)(f"模型接口 HTTP {code}", status=code) from None
        except (TimeoutError, ModelTimeout):
            raise ModelTimeout(f"模型流式调用超过 {self.timeout_sec} 秒") from None
        except urllib.error.URLError as error:
            if _is_tls_verification_error(error):
                err = verification_failure()
                err.context["tls_verification_failed"] = True
                raise err from None
            raise ModelUnavailable("模型接口不可达") from None

        _emit(redactor.flush())
        self.requests_made += 1
        final_text = redact_text("".join(emitted))
        if key:
            final_text = final_text.replace(key, "[REDACTED]")
        known_usage = reported_usage({"usage": usage}, self.api_format) if usage else None
        if not final_text.strip() or finish_reason == "length":
            raise ModelResponseIncomplete(
                "模型输出未完成或没有可见文本",
                finish_reason="length" if finish_reason == "length" else "empty_text",
                usage=known_usage,
                model=model_name,
            )
        return Completion(
            text=final_text,
            model=model_name,
            prompt_tokens=known_usage["prompt_tokens"] if known_usage is not None else 0,
            completion_tokens=known_usage["completion_tokens"] if known_usage is not None else 0,
            latency_ms=int((time.monotonic() - started) * 1000),
            stopped_reason=finish_reason,
            raw={
                "id": response_id,
                "finish_reason": finish_reason or None,
                "usage_reported": known_usage is not None,
                "usage": token_usage_details(usage),
                "streamed": True,
            },
        )

    def _parse_openai_chat_json(self, payload: dict[str, Any], *, latency_ms: int) -> Completion:
        known_usage = reported_usage(payload, self.api_format)
        if payload.get("usage") and known_usage is None:
            raise ModelError("model provider returned malformed token usage")
        try:
            choice = payload["choices"][0]
            text = choice["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ModelError("unexpected model response shape", usage=known_usage) from None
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

    def _complete_once(
        self,
        messages: list[Message],
        *,
        temperature=0.0,
        max_tokens=4096,
        response_format_json=False,
    ):
        options = validate_options(self.api_format, self.request_options)
        started = time.monotonic()
        extra = options.get("extra_body", {})
        if self.api_format == "openai_chat":
            body = {
                "model": self.model,
                "messages": [m.to_payload() for m in messages],
                options.get("token_limit_field", "max_tokens"): max_tokens,
                **extra,
            }
            if options.get("send_temperature", True):
                body["temperature"] = temperature
            if response_format_json and options.get("send_json_mode", True):
                body["response_format"] = {"type": "json_object"}
            path = "/chat/completions"
        elif self.api_format == "openai_responses":
            body = {
                "model": self.model,
                "input": [m.to_payload() for m in messages],
                "max_output_tokens": max_tokens,
                "store": False,
                **extra,
            }
            if options.get("send_temperature", False):
                body["temperature"] = temperature
            if response_format_json and options.get("send_json_mode", True):
                body["text"] = {"format": {"type": "json_object"}}
            path = "/responses"
        elif self.api_format == "anthropic":
            body = {
                "model": self.model,
                "max_tokens": max_tokens,
                "messages": [m.to_payload() for m in messages if m.role not in {"system", "developer"}],
                **extra,
            }
            system = "\n\n".join(m.content for m in messages if m.role in {"system", "developer"})
            if system:
                body["system"] = system
            if options.get("send_temperature", False):
                body["temperature"] = temperature
            path = "/messages"
        else:
            config = {"maxOutputTokens": max_tokens}
            if options.get("send_temperature", False):
                config["temperature"] = temperature
            if response_format_json and options.get("send_json_mode", True):
                config["responseMimeType"] = "application/json"
            if "top_p" in extra:
                config["topP"] = extra["top_p"]
            if "top_k" in extra:
                config["topK"] = extra["top_k"]
            if "thinking_config" in extra:
                config["thinkingConfig"] = extra["thinking_config"]
            body = {
                "contents": [
                    {
                        "role": "model" if m.role == "assistant" else "user",
                        "parts": [{"text": m.content}],
                    }
                    for m in messages
                    if m.role not in {"system", "developer"}
                ],
                "generationConfig": config,
            }
            system = "\n\n".join(m.content for m in messages if m.role in {"system", "developer"})
            if system:
                body["systemInstruction"] = {"parts": [{"text": system}]}
            path = "/models/" + urllib.parse.quote(self.model.removeprefix("models/"), safe="-._") + ":generateContent"
        payload, safe, recovered = self._json(path, body)
        known_usage = reported_usage(payload, self.api_format)
        if self.api_format == "openai_chat" and payload.get("usage") and known_usage is None:
            raise ModelError("model provider returned malformed token usage")
        latency = int((time.monotonic() - started) * 1000)
        try:
            if self.api_format == "openai_chat":
                choice = payload["choices"][0]
                if choice["message"].get("tool_calls"):
                    raise ValueError("unrequested tools")
                text = choice["message"]["content"]
                if isinstance(text, list):
                    text = "".join(part.get("text", "") for part in text if part.get("type") == "text")
                usage = payload.get("usage") or {}
                prompt, output = usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
                stop = choice.get("finish_reason", "")
            elif self.api_format == "openai_responses":
                if payload.get("error"):
                    raise ValueError("provider error")
                resp_status = payload.get("status")
                if resp_status == "incomplete":
                    usage = payload.get("usage") or {}
                    prompt = usage.get("input_tokens", 0)
                    output = usage.get("output_tokens", 0)
                    inc_details = payload.get("incomplete_details") or {}
                    inc_reason = str(inc_details.get("reason") or "length") if isinstance(inc_details, dict) else "length"
                    raise ModelResponseIncomplete(
                        "模型输出未完成或达到长度上限，请增加输出预算后重试",
                        finish_reason="length" if inc_reason in {"max_output_tokens", "length"} else inc_reason,
                        usage={
                            **token_usage_details(usage),
                            "prompt_tokens": int(prompt or 0),
                            "completion_tokens": int(output or 0),
                        }
                        if usage
                        else None,
                        model=safe(payload.get("model", self.model)),
                    )
                if resp_status not in {None, "completed"}:
                    raise ValueError("incomplete response")
                messages_out = [item for item in payload["output"] if item.get("type") == "message"]
                if any(item.get("type", "").endswith("_call") for item in payload["output"]):
                    raise ValueError("unrequested tools")
                text = "".join(part["text"] for item in messages_out for part in item.get("content", []) if part.get("type") == "output_text")
                usage = payload.get("usage") or {}
                prompt, output = usage.get("input_tokens", 0), usage.get("output_tokens", 0)
                stop = payload.get("status", "")
            elif self.api_format == "anthropic":
                if any(part.get("type") == "tool_use" for part in payload["content"]):
                    raise ValueError("unrequested tools")
                text = "".join(part["text"] for part in payload["content"] if part.get("type") == "text")
                usage = payload.get("usage") or {}
                prompt = sum(
                    int(usage.get(k, 0) or 0)
                    for k in (
                        "input_tokens",
                        "cache_creation_input_tokens",
                        "cache_read_input_tokens",
                    )
                )
                output, stop = usage.get("output_tokens", 0), payload.get("stop_reason", "")
            else:
                candidate = payload["candidates"][0]
                parts = candidate["content"]["parts"]
                if any("functionCall" in part for part in parts):
                    raise ValueError("unrequested tools")
                text = "".join(part["text"] for part in parts if "text" in part and not part.get("thought"))
                usage = payload.get("usageMetadata") or {}
                prompt = usage.get("promptTokenCount", 0)
                output = int(usage.get("candidatesTokenCount", 0) or 0) + int(usage.get("thoughtsTokenCount", 0) or 0)
                stop = candidate.get("finishReason", "")
            if int(prompt or 0) < 0 or int(output or 0) < 0:
                raise ValueError("invalid usage")
            if not isinstance(text, str) or not text.strip() or str(stop) in {"length", "max_tokens", "MAX_TOKENS"}:
                raise ModelResponseIncomplete(
                    "模型输出未完成或没有可见文本，请增加输出预算后重试",
                    finish_reason="length" if str(stop) in {"length", "max_tokens", "MAX_TOKENS"} else "empty_text",
                    usage={
                        **token_usage_details(usage),
                        "prompt_tokens": int(prompt or 0),
                        "completion_tokens": int(output or 0),
                    }
                    if usage
                    else None,
                    model=safe(payload.get("model", payload.get("modelVersion", self.model))),
                )
        except (KeyError, IndexError, TypeError, ValueError):
            raise ModelError(
                "模型没有返回有效的文本回答；请检查模型是否支持文本生成、协议是否匹配，或增加输出上限",
                usage=known_usage,
                transport_incomplete=recovered,
            ) from None
        return Completion(
            safe(text),
            safe(payload.get("model", payload.get("modelVersion", self.model))),
            int(prompt or 0),
            int(output or 0),
            latency,
            raw={
                "usage_reported": bool(usage),
                "api_format": self.api_format,
                "usage": token_usage_details(usage),
                "http_framing_recovered": recovered,
            },
            stopped_reason="length" if str(stop) in {"length", "max_tokens", "MAX_TOKENS"} else safe(stop),
        )

    def list_models(self):
        path = "/models?pageSize=100" if self.api_format == "gemini" else "/models?limit=100" if self.api_format == "anthropic" else "/models"
        payload, safe, _recovered = self._json(path)
        if self.api_format == "gemini":
            values = payload.get("models") if isinstance(payload, dict) else None
        elif isinstance(payload, dict):
            values = payload.get("data")
            if not isinstance(values, list):
                values = payload.get("models")
        elif isinstance(payload, list):
            values = payload
        else:
            values = None
        if not isinstance(values, list):
            raise ModelError("接口没有返回模型列表，请手动填写控制台中的模型 ID")
        models = []
        for value in values[:1000]:
            if isinstance(value, str) and value.strip():
                clean_id = safe(value.strip())
                models.append({"id": clean_id, "name": clean_id})
                continue
            if not isinstance(value, dict):
                continue
            if self.api_format == "gemini" and "generateContent" not in value.get("supportedGenerationMethods", []):
                continue
            identity = value.get("id", value.get("name", ""))
            if isinstance(identity, str) and identity:
                models.append(
                    {
                        "id": safe(identity.removeprefix("models/")),
                        "name": safe(value.get("display_name", value.get("displayName", identity))),
                    }
                )
        return models


def build_client(provider, *, api_key_resolver, name=""):
    return MultiProviderClient(
        name=name or provider.name,
        model=provider.model,
        base_url=provider.base_url,
        timeout_sec=provider.timeout_sec,
        api_key_resolver=api_key_resolver,
        api_format=provider.api_format,
        request_options=dict(provider.request_options),
    )
