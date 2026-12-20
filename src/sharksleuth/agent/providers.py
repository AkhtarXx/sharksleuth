"""Provider-neutral LLM adapters for SharkSleuth.

The agent core speaks one canonical format:

* user: ``{"role": "user", "content": "..."}``
* assistant: ``{"role": "assistant", "content": "...", "tool_calls": [
  {"id": "...", "name": "...", "arguments": {...}}]}``
* tool: ``{"role": "tool", "tool_call_id": "...", "name": "...", "content": "..."}``

Tools use ``{"name": "...", "description": "...", "input_schema": {...}}``.

``base_url`` is expected to include the API version prefix (for example
``https://api.openai.com/v1`` or ``http://localhost:11434/v1``).  The adapters
append only the endpoint path (``/chat/completions``, ``/responses`` or
``/messages``) after stripping trailing slashes.  A full endpoint URL is not a
valid ``base_url``.

Only the Python 3.11 standard library is used.  API keys are read from the
configured environment variable (or, as a discouraged option, ``api_key`` in
the profile) and are never placed in responses, exceptions or error details.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "ToolCall",
    "LLMResponse",
    "ProviderError",
    "Provider",
    "OpenAICompatibleProvider",
    "OpenAIResponsesProvider",
    "AnthropicProvider",
    "MockProvider",
    "ScriptedProvider",
    "create_provider",
]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Authorization/x-api-key headers are never forwarded to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url, code, f"Redirect blocked (HTTP {code}); update base_url to the final HTTPS endpoint", headers, fp
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


_DEFAULT_BASE_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "ollama": "http://localhost:11434/v1",
    "lmstudio": "http://localhost:1234/v1",
    "anthropic": "https://api.anthropic.com/v1",
}
_MAX_RETRIES = 2
_BASE_RETRY_DELAY_S = 0.25
_ANTHROPIC_DEFAULT_MAX_TOKENS = 4096
_ANTHROPIC_DEFAULT_VERSION = "2023-06-01"
# Raw provider responses are scrubbed for realistic keys, while very short
# dummy keys used in tests ("test", "fake", ...) must not corrupt ordinary prose.
# Exceptions and error details are always scrubbed for every key length.
_RAW_SECRET_MIN_LEN = 6


@dataclass
class ToolCall:
    """A normalized tool invocation requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    """A normalized model turn."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str | None = None
    raw: dict[str, Any] | None = None
    usage: dict[str, Any] = field(default_factory=dict)


class ProviderError(RuntimeError):
    """A provider failure with transport and retry metadata."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        retryable: bool = False,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.retryable = retryable
        self.details = details


class Provider(ABC):
    """Abstract interface implemented by all LLM adapters."""

    name: str
    model: str

    @abstractmethod
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        system: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> LLMResponse:
        """Send one conversation turn and return the normalized response."""
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "... [truncated]"


def _default_input_schema() -> dict[str, Any]:
    return {"type": "object", "properties": {}}


def _chat_message_text(content: Any) -> str:
    """Flatten string or content-part list message content into text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                text = part.get("text")
                if isinstance(text, str):
                    parts.append(text)
                elif text is not None and part.get("type") in ("text", "output_text", "input_text"):
                    parts.append(str(text))
        return "".join(parts)
    return str(content)


def _content_to_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return _chat_message_text(content)
    if isinstance(content, dict):
        try:
            return json.dumps(content, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(content)
    return str(content)


def _snapshot(value: Any) -> Any:
    """Return a JSON-safe deep copy where possible (used by MockProvider)."""
    if value is None:
        return None
    try:
        return json.loads(json.dumps(value, ensure_ascii=False))
    except (TypeError, ValueError):
        return value


def _is_local_base_url(base_url: str) -> bool:
    # Strict hostname check shared with the privacy policy (no substring/spoofable matches).
    from ..config import is_local_url
    return is_local_url(base_url)


def _resolve_timeout(profile: dict[str, Any], timeout_s: float) -> float:
    """Resolve timeout: an explicit non-default argument wins over profile."""
    try:
        argument_value = float(timeout_s)
    except (TypeError, ValueError):
        raise ProviderError("timeout_s must be a positive number", retryable=False) from None
    raw_profile_value = profile.get("timeout_s")
    if raw_profile_value is None or argument_value != 120.0:
        raw_value: Any = argument_value
    else:
        raw_value = raw_profile_value
    try:
        value = float(raw_value)
    except (TypeError, ValueError):
        raise ProviderError("timeout_s must be a positive number", retryable=False) from None
    if not (value > 0):
        raise ProviderError("timeout_s must be a positive number", retryable=False)
    return value


def _resolve_base_url(profile: dict[str, Any], kind: str, default_base_url: str | None) -> str:
    raw = profile.get("base_url")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raw = default_base_url if default_base_url is not None else _DEFAULT_BASE_URLS.get(kind)
    if raw is None:
        raise ProviderError(
            f"Provider '{kind}' requires 'base_url' (expected a URL including the API "
            "version prefix, for example 'http://localhost:8000/v1')",
            retryable=False,
        )
    if not isinstance(raw, str):
        raise ProviderError(f"Invalid base_url for provider '{kind}': expected a string URL", retryable=False)
    base_url = raw.strip().rstrip("/")
    lower = base_url.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")) or any(ch.isspace() for ch in base_url):
        raise ProviderError(
            f"Invalid base_url for provider '{kind}': expected an http(s) URL such as "
            "'https://api.openai.com/v1'",
            retryable=False,
        )
    authority = base_url.split("://", 1)[1].split("/", 1)[0]
    if not authority:
        raise ProviderError(f"Invalid base_url for provider '{kind}': missing host", retryable=False)
    return base_url


def _normalize_headers(profile: dict[str, Any]) -> dict[str, str]:
    raw = profile.get("headers")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProviderError("profile 'headers' must be a dict", retryable=False)
    headers: dict[str, str] = {}
    for key, value in raw.items():
        if value is None:
            continue
        headers[str(key)] = str(value)
    return headers


def _set_header(headers: dict[str, str], name: str, value: str) -> None:
    for existing in [key for key in headers if key.lower() == name.lower()]:
        del headers[existing]
    headers[name] = value


def _merge_headers(base: dict[str, str], extra: dict[str, str]) -> dict[str, str]:
    merged = dict(base)
    for key, value in extra.items():
        _set_header(merged, key, value)
    return merged


def _resolve_quirks(profile: dict[str, Any]) -> dict[str, Any]:
    raw = profile.get("quirks")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProviderError("profile 'quirks' must be a dict", retryable=False)
    return raw


def _resolve_max_retries(quirks: dict[str, Any]) -> int:
    raw = quirks.get("max_retries")
    if raw is None:
        return _MAX_RETRIES
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return _MAX_RETRIES
    return max(0, min(_MAX_RETRIES, value))


def _resolve_protocol(profile: dict[str, Any], default: str) -> str:
    raw = profile.get("protocol")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if not isinstance(raw, str):
        raise ProviderError("profile 'protocol' must be a string", retryable=False)
    return raw.strip().lower()


def _resolve_auth(profile: dict[str, Any], kind: str, base_url: str) -> tuple[str | None, str | None]:
    """Resolve the API key.

    Returns ``(wire_key, secret_to_redact)``.  Placeholders such as Ollama's
    ``"ollama"`` are sent on the wire but are not treated as secrets.
    """
    explicit = profile.get("api_key")
    if explicit is not None:
        explicit_value = str(explicit).strip()
        if explicit_value:
            if kind == "ollama" and explicit_value == "ollama":
                return explicit_value, None
            return explicit_value, explicit_value

    raw_env = profile.get("api_key_env")
    env_name: str | None = None
    if raw_env is not None and str(raw_env).strip():
        env_name = str(raw_env).strip()
    env_explicit = env_name is not None
    local = _is_local_base_url(base_url)

    if kind == "openai":
        required = True
        placeholder: str | None = None
        if env_name is None:
            env_name = "OPENAI_API_KEY"
    elif kind == "anthropic":
        required = True
        placeholder = None
        if env_name is None:
            env_name = "ANTHROPIC_API_KEY"
    elif kind == "ollama":
        placeholder = "ollama"
        required = (not local) and env_explicit
    elif kind == "lmstudio":
        placeholder = None
        required = (not local) and env_explicit
    else:
        placeholder = None
        required = not local
        if required and env_name is None:
            env_name = "OPENAI_API_KEY"

    if env_name:
        env_value = os.environ.get(env_name)
        if env_value is not None and env_value.strip():
            value = env_value.strip()
            if kind == "ollama" and value == "ollama":
                return value, None
            return value, value

    if required:
        # All required branches above set env_name to a concrete variable.
        env_hint = env_name or "OPENAI_API_KEY"
        raise ProviderError(
            f"Missing API key for provider '{kind}': set environment variable {env_hint}",
            retryable=False,
        )
    return placeholder, None


def _tool_spec(tool: Any) -> tuple[str, str, dict[str, Any]]:
    """Return ``(name, description, input_schema)`` for a canonical tool."""
    if not isinstance(tool, dict):
        raise ProviderError("tool definition must be a dict", retryable=False)
    source: dict[str, Any] = tool
    if "name" not in source and isinstance(source.get("function"), dict):
        source = source["function"]
    name = source.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ProviderError("tool definition is missing a non-empty 'name'", retryable=False)
    description = source.get("description")
    if description is None:
        description = ""
    elif not isinstance(description, str):
        description = str(description)
    schema = source.get("input_schema")
    if schema is None:
        schema = source.get("parameters")
    if schema is None:
        schema = _default_input_schema()
    if not isinstance(schema, dict):
        raise ProviderError(f"tool '{name}' input_schema must be a dict", retryable=False)
    return name, description, dict(schema)


def _normalize_tool_call(tool_call: Any, index: int) -> tuple[str, str, Any]:
    """Extract ``(id, name, raw_arguments)`` from an outgoing canonical call."""
    if isinstance(tool_call, ToolCall):
        call_id: Any = tool_call.id
        name: Any = tool_call.name
        raw_arguments: Any = tool_call.arguments
    elif isinstance(tool_call, dict):
        function = tool_call.get("function")
        if not isinstance(function, dict):
            function = None
        call_id = tool_call.get("id")
        if call_id is None:
            call_id = tool_call.get("call_id")
        if call_id is None and function is not None:
            call_id = function.get("id")
        name = tool_call.get("name")
        if name is None and function is not None:
            name = function.get("name")
        if "arguments" in tool_call:
            raw_arguments = tool_call.get("arguments")
        elif "input" in tool_call:
            raw_arguments = tool_call.get("input")
        elif function is not None:
            raw_arguments = function.get("arguments")
        else:
            raw_arguments = {}
    else:
        raise ProviderError("assistant tool call must be a dict or ToolCall", retryable=False)
    if call_id is None or str(call_id).strip() == "":
        call_id = f"call_{index + 1}"
    if not isinstance(name, str) or not name.strip():
        raise ProviderError("assistant tool call is missing a non-empty 'name'", retryable=False)
    return str(call_id), name, raw_arguments


def _coerce_arguments(raw: Any) -> dict[str, Any]:
    """Parse tool arguments from a dict or JSON string.

    Empty/whitespace strings are treated as ``{}`` for providers that send no
    payload for zero-argument tools.  Any other malformed or non-object JSON
    raises ``ProviderError`` with ``retryable=False``.
    """
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ProviderError(
                "invalid tool arguments",
                retryable=False,
                details={"raw_arguments": raw, "reason": str(exc)},
            ) from None
        if not isinstance(parsed, dict):
            raise ProviderError(
                "invalid tool arguments",
                retryable=False,
                details={
                    "raw_arguments": raw,
                    "reason": "tool arguments must decode to a JSON object",
                },
            )
        return parsed
    raise ProviderError(
        "invalid tool arguments",
        retryable=False,
        details={
            "raw_arguments": raw,
            "reason": "tool arguments must be a JSON object or JSON string",
        },
    )


def _extract_error_message(body_text: str, parsed: Any) -> str:
    if isinstance(parsed, dict):
        error = parsed.get("error")
        if isinstance(error, dict):
            for key in ("message", "detail", "type", "code"):
                value = error.get(key)
                if value is not None and str(value).strip():
                    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        elif isinstance(error, str) and error.strip():
            return error.strip()
        for key in ("message", "detail", "error_description", "msg"):
            value = parsed.get(key)
            if value is not None and str(value).strip():
                return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        return json.dumps(parsed, ensure_ascii=False)
    if isinstance(parsed, str) and parsed.strip():
        return parsed.strip()
    if parsed is not None:
        return json.dumps(parsed, ensure_ascii=False)
    return body_text.strip()


def _read_http_error_body(exc: urllib.error.HTTPError) -> str:
    try:
        data = exc.read()
    except Exception:
        return ""
    if data is None:
        return ""
    if isinstance(data, bytes):
        charset = "utf-8"
        try:
            headers = getattr(exc, "headers", None)
            if headers is not None:
                charset = headers.get_content_charset() or "utf-8"
        except Exception:
            charset = "utf-8"
        try:
            return data.decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            return data.decode("utf-8", errors="replace")
    return str(data)


def _response_charset(response: Any) -> str:
    try:
        headers = getattr(response, "headers", None)
        if headers is not None:
            charset = headers.get_content_charset()
            if charset:
                return str(charset)
    except Exception:
        pass
    return "utf-8"


def _anthropic_content_blocks(content: Any) -> list[dict[str, Any]]:
    if isinstance(content, list):
        return list(content)
    if isinstance(content, str):
        return [{"type": "text", "text": content}] if content else []
    text = _content_to_text(content)
    return [{"type": "text", "text": text}] if text else []


def _append_anthropic_message(messages: list[dict[str, Any]], new_message: dict[str, Any]) -> None:
    """Append a message, merging adjacent same-role turns into content blocks."""
    if not messages or messages[-1].get("role") != new_message.get("role"):
        messages.append(new_message)
        return
    previous = messages[-1]
    previous_blocks = _anthropic_content_blocks(previous.get("content"))
    new_blocks = _anthropic_content_blocks(new_message.get("content"))
    if new_message.get("role") == "user":
        new_has_tool_result = any(
            isinstance(block, dict) and block.get("type") == "tool_result" for block in new_blocks
        )
        previous_has_non_tool = any(
            not (isinstance(block, dict) and block.get("type") == "tool_result")
            for block in previous_blocks
        )
        if new_has_tool_result and previous_has_non_tool:
            previous["content"] = new_blocks + previous_blocks
            return
    previous["content"] = previous_blocks + new_blocks


# ---------------------------------------------------------------------------
# HTTP-backed providers
# ---------------------------------------------------------------------------


class _HTTPProvider(Provider):
    _ENDPOINT_PATH: str = ""
    _DEFAULT_KIND: str = "openai_compatible"
    _DEFAULT_BASE_URL: str | None = None
    _PROTOCOL: str = ""

    def __init__(self, profile: dict[str, Any], *, timeout_s: float = 120.0) -> None:
        if not isinstance(profile, dict):
            raise ProviderError("profile must be a dict", retryable=False)
        raw_provider = profile.get("provider")
        if raw_provider is None or (isinstance(raw_provider, str) and not raw_provider.strip()):
            kind = self._DEFAULT_KIND
        else:
            kind = str(raw_provider).strip().lower()
        self.name = kind
        self.protocol = self._PROTOCOL
        self.base_url = _resolve_base_url(profile, kind, self._DEFAULT_BASE_URL)
        self.endpoint = f"{self.base_url}{self._ENDPOINT_PATH}"

        api_key, secret = _resolve_auth(profile, kind, self.base_url)
        self._api_key = api_key
        self._secrets: list[str] = [secret] if secret else []

        model = profile.get("model")
        if model is None or not str(model).strip():
            raise ProviderError(
                f"Profile for provider '{kind}' is missing a non-empty 'model'",
                retryable=False,
            )
        self.model = str(model).strip()
        self.timeout_s = _resolve_timeout(profile, timeout_s)
        self._custom_headers = _normalize_headers(profile)
        self.quirks = _resolve_quirks(profile)
        self.max_retries = _resolve_max_retries(self.quirks)
        self.default_max_tokens = profile.get("max_tokens")
        self.default_temperature = profile.get("temperature")

    # -- public API ---------------------------------------------------------

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        system: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> LLMResponse:
        if not isinstance(messages, (list, tuple)):
            raise ProviderError("messages must be a list", retryable=False)
        if tools is not None and not isinstance(tools, (list, tuple)):
            raise ProviderError("tools must be a list or None", retryable=False)
        effective_max_tokens = max_tokens if max_tokens is not None else self.default_max_tokens
        effective_temperature = temperature if temperature is not None else self.default_temperature
        payload = self._build_payload(
            list(messages),
            list(tools) if tools is not None else None,
            system=system,
            max_tokens=effective_max_tokens,
            temperature=effective_temperature,
        )
        raw = self._post_json(payload)
        return self._parse_response(raw)

    # -- transport ----------------------------------------------------------

    def _request_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        headers = _merge_headers(headers, self._custom_headers)
        if self._api_key:
            _set_header(headers, "Authorization", f"Bearer {self._api_key}")
        return headers

    def _sanitize_text(self, text: Any, *, min_secret_len: int = 1) -> str:
        value = "" if text is None else str(text)
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret and len(secret) >= min_secret_len:
                value = value.replace(secret, "[REDACTED]")
        return value

    def _sanitize_obj(self, value: Any, *, min_secret_len: int = 1) -> Any:
        if not self._secrets:
            return value
        if isinstance(value, str):
            return self._sanitize_text(value, min_secret_len=min_secret_len)
        if isinstance(value, dict):
            return {
                key: self._sanitize_obj(item, min_secret_len=min_secret_len)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._sanitize_obj(item, min_secret_len=min_secret_len) for item in value]
        return value

    def _parse_tool_arguments(
        self,
        raw_arguments: Any,
        *,
        tool_call_id: str,
        tool_name: str,
    ) -> dict[str, Any]:
        try:
            return _coerce_arguments(raw_arguments)
        except ProviderError as exc:
            details: dict[str, Any] = {
                "provider": self.name,
                "tool_call_id": tool_call_id,
                "tool_name": tool_name,
            }
            if isinstance(exc.details, dict):
                for key, value in exc.details.items():
                    if key == "raw_arguments":
                        details[key] = self._sanitize_obj(value)
                    else:
                        details[key] = value
            details.setdefault("raw_arguments", self._sanitize_obj(raw_arguments))
            if "reason" not in details:
                details["reason"] = "invalid tool arguments"
            raise ProviderError(
                "invalid tool arguments",
                status=None,
                retryable=False,
                details=details,
            ) from None

    def _apply_omit_fields(self, payload: dict[str, Any]) -> None:
        omit_fields = self.quirks.get("omit_fields")
        if isinstance(omit_fields, (list, tuple)):
            for field_name in omit_fields:
                if isinstance(field_name, str):
                    payload.pop(field_name, None)

    def _sleep_before_retry(self, attempt: int) -> None:
        # 0.25s + 0.5s at most = 0.75s total for two retries.
        time.sleep(_BASE_RETRY_DELAY_S * (2**attempt))

    def _make_http_error(self, status: int, body_text: str) -> ProviderError:
        stripped = body_text.strip()
        parsed: Any = None
        if stripped:
            try:
                parsed = json.loads(stripped)
            except (json.JSONDecodeError, TypeError):
                parsed = None
        raw_message = _extract_error_message(stripped, parsed)
        message = _truncate(
            self._sanitize_text(raw_message or "request failed with empty error body"),
            1500,
        )
        if parsed is not None:
            body_details: Any = self._sanitize_obj(parsed)
        else:
            body_details = _truncate(self._sanitize_text(stripped), 4000)
        retryable = status == 429 or 500 <= status <= 599
        return ProviderError(
            f"{self.name} API error (HTTP {status}): {message}",
            status=status,
            retryable=retryable,
            details={"status": status, "body": body_details},
        )

    def _decode_success_json(self, status: int | None, body_text: str) -> dict[str, Any]:
        try:
            parsed = json.loads(body_text)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ProviderError(
                f"{self.name} returned invalid JSON",
                status=status,
                retryable=False,
                details={
                    "status": status,
                    "body": _truncate(self._sanitize_text(body_text), 2000),
                    "error": str(exc),
                },
            ) from None
        if not isinstance(parsed, dict):
            raise ProviderError(
                f"{self.name} returned a non-object JSON response",
                status=status,
                retryable=False,
                details={"status": status, "body": self._sanitize_obj(parsed)},
            )
        sanitized = self._sanitize_obj(parsed, min_secret_len=_RAW_SECRET_MIN_LEN)
        return sanitized if isinstance(sanitized, dict) else {}

    def _post_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ProviderError(
                f"{self.name} request payload is not JSON-serializable: {exc}",
                retryable=False,
            ) from None

        attempts = self.max_retries + 1
        for attempt in range(attempts):
            try:
                request = urllib.request.Request(
                    self.endpoint,
                    data=data,
                    headers=self._request_headers(),
                    method="POST",
                )
                with _NO_REDIRECT_OPENER.open(request, timeout=self.timeout_s) as response:
                    status_value = getattr(response, "status", None)
                    if status_value is None:
                        status_value = response.getcode()
                    status = int(status_value) if status_value is not None else None
                    body_bytes = response.read()
                    charset = _response_charset(response)
            except urllib.error.HTTPError as exc:
                error = self._make_http_error(int(exc.code), _read_http_error_body(exc))
                if error.retryable and attempt < self.max_retries:
                    self._sleep_before_retry(attempt)
                    continue
                raise error from None
            except OSError as exc:
                reason = getattr(exc, "reason", None)
                if reason is None:
                    reason = exc
                is_timeout = isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError)
                if is_timeout:
                    message = f"{self.name} request timed out after {self.timeout_s:g}s"
                else:
                    message = f"{self.name} request failed: {reason}"
                error = ProviderError(
                    _truncate(self._sanitize_text(message), 1500),
                    status=None,
                    retryable=True,
                    details=self._sanitize_obj({"error": str(reason), "timeout": is_timeout}),
                )
                if attempt < self.max_retries:
                    self._sleep_before_retry(attempt)
                    continue
                raise error from None
            except Exception as exc:
                raise ProviderError(
                    _truncate(self._sanitize_text(f"{self.name} request failed: {exc}"), 1500),
                    status=None,
                    retryable=False,
                    details=self._sanitize_obj({"error": str(exc)}),
                ) from None

            if status is not None and not (200 <= status < 300):
                error = self._make_http_error(status, body_bytes.decode("utf-8", errors="replace"))
                if error.retryable and attempt < self.max_retries:
                    self._sleep_before_retry(attempt)
                    continue
                raise error

            try:
                body_text = body_bytes.decode(charset, errors="replace")
            except (LookupError, UnicodeError):
                body_text = body_bytes.decode("utf-8", errors="replace")
            return self._decode_success_json(status, body_text)

        raise ProviderError(
            f"{self.name} request failed after {attempts} attempts",
            retryable=True,
        )

    # -- subclass hooks -----------------------------------------------------

    @abstractmethod
    def _build_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        *,
        system: str | None,
        max_tokens: int | None,
        temperature: float | None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def _parse_response(self, raw: dict[str, Any]) -> LLMResponse:
        raise NotImplementedError


class OpenAICompatibleProvider(_HTTPProvider):
    """OpenAI Chat Completions adapter.

    ``base_url`` must include the version prefix (for example
    ``https://api.openai.com/v1``); requests go to
    ``{base_url}/chat/completions``.
    """

    _ENDPOINT_PATH = "/chat/completions"
    _DEFAULT_KIND = "openai_compatible"
    _PROTOCOL = "chat_completions"

    def _chat_messages(
        self,
        messages: list[dict[str, Any]],
        system: str | None,
    ) -> list[dict[str, Any]]:
        converted: list[dict[str, Any]] = []
        if system is not None:
            converted.append({"role": "system", "content": _content_to_text(system)})
        for message in messages:
            if not isinstance(message, dict):
                raise ProviderError("each message must be a dict", retryable=False)
            role = message.get("role")
            if role in ("system", "developer", "user"):
                converted.append({"role": role, "content": _content_to_text(message.get("content"))})
            elif role == "assistant":
                item: dict[str, Any] = {
                    "role": "assistant",
                    "content": _content_to_text(message.get("content")),
                }
                raw_tool_calls = message.get("tool_calls") or []
                if not isinstance(raw_tool_calls, (list, tuple)):
                    raise ProviderError("assistant 'tool_calls' must be a list", retryable=False)
                if raw_tool_calls:
                    tool_calls: list[dict[str, Any]] = []
                    for index, tool_call in enumerate(raw_tool_calls):
                        call_id, name, raw_arguments = _normalize_tool_call(tool_call, index)
                        arguments = self._parse_tool_arguments(
                            raw_arguments,
                            tool_call_id=call_id,
                            tool_name=name,
                        )
                        tool_calls.append(
                            {
                                "id": call_id,
                                "type": "function",
                                "function": {
                                    "name": name,
                                    "arguments": json.dumps(arguments, ensure_ascii=False),
                                },
                            }
                        )
                    item["tool_calls"] = tool_calls
                converted.append(item)
            elif role == "tool":
                call_id = message.get("tool_call_id")
                if call_id is None or str(call_id).strip() == "":
                    raise ProviderError("tool message is missing 'tool_call_id'", retryable=False)
                # Chat Completions tool messages are role/content/tool_call_id;
                # the canonical "name" is intentionally not forwarded.
                converted.append(
                    {
                        "role": "tool",
                        "tool_call_id": str(call_id),
                        "content": _content_to_text(message.get("content")),
                    }
                )
            else:
                raise ProviderError(f"Unsupported message role: {role!r}", retryable=False)
        return converted

    def _build_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        *,
        system: str | None,
        max_tokens: int | None,
        temperature: float | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": self._chat_messages(messages, system),
        }
        if tools:
            converted_tools: list[dict[str, Any]] = []
            for tool in tools:
                name, description, schema = _tool_spec(tool)
                converted_tools.append(
                    {
                        "type": "function",
                        "function": {
                            "name": name,
                            "description": description,
                            "parameters": schema,
                        },
                    }
                )
            payload["tools"] = converted_tools
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if temperature is not None:
            payload["temperature"] = temperature
        self._apply_omit_fields(payload)
        return payload

    def _parse_response(self, raw: dict[str, Any]) -> LLMResponse:
        choices = raw.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderError(
                f"{self.name} response is missing a non-empty 'choices' list",
                status=None,
                retryable=False,
                details={"response": raw},
            )
        choice = choices[0]
        if not isinstance(choice, dict):
            raise ProviderError(
                f"{self.name} response choice is not an object",
                status=None,
                retryable=False,
                details={"response": raw},
            )
        message = choice.get("message")
        if not isinstance(message, dict):
            raise ProviderError(
                f"{self.name} response choice is missing a 'message' object",
                status=None,
                retryable=False,
                details={"response": raw},
            )

        text = _chat_message_text(message.get("content"))
        raw_tool_calls = message.get("tool_calls")
        if raw_tool_calls is None:
            raw_tool_calls = []
        if not isinstance(raw_tool_calls, list):
            raise ProviderError(
                f"{self.name} response 'tool_calls' must be a list",
                status=None,
                retryable=False,
                details={"response": raw},
            )

        tool_calls: list[ToolCall] = []
        for index, raw_tool_call in enumerate(raw_tool_calls):
            if not isinstance(raw_tool_call, dict):
                raise ProviderError(
                    f"{self.name} response contains a non-object tool call",
                    status=None,
                    retryable=False,
                    details={"tool_call": raw_tool_call},
                )
            function = raw_tool_call.get("function")
            if not isinstance(function, dict):
                if "name" in raw_tool_call:
                    function = raw_tool_call
                else:
                    raise ProviderError(
                        f"{self.name} response tool call is missing a 'function' object",
                        status=None,
                        retryable=False,
                        details={"tool_call": raw_tool_call},
                    )
            call_id = raw_tool_call.get("id")
            if call_id is None or str(call_id).strip() == "":
                call_id = raw_tool_call.get("call_id")
            if call_id is None or str(call_id).strip() == "":
                call_id = f"call_{index + 1}"
            name = function.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ProviderError(
                    f"{self.name} response tool call is missing a non-empty function name",
                    status=None,
                    retryable=False,
                    details={"tool_call": raw_tool_call},
                )
            arguments = self._parse_tool_arguments(
                function.get("arguments"),
                tool_call_id=str(call_id),
                tool_name=name,
            )
            tool_calls.append(ToolCall(id=str(call_id), name=name, arguments=arguments))

        finish_reason = choice.get("finish_reason")
        if finish_reason is not None and not isinstance(finish_reason, str):
            finish_reason = str(finish_reason)
        usage = raw.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            raw=raw,
            usage=usage,
        )


class OpenAIResponsesProvider(_HTTPProvider):
    """OpenAI Responses API adapter.

    ``base_url`` must include the version prefix (for example
    ``https://api.openai.com/v1``); requests go to ``{base_url}/responses``.
    Set ``quirks.store`` to ``False`` (or ``quirks.store_false``/``no_store``)
    to send ``"store": false``.
    """

    _ENDPOINT_PATH = "/responses"
    _DEFAULT_KIND = "openai"
    _PROTOCOL = "responses"

    def _responses_input(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for message in messages:
            if not isinstance(message, dict):
                raise ProviderError("each message must be a dict", retryable=False)
            role = message.get("role")
            if role in ("system", "developer", "user"):
                items.append({"role": role, "content": _content_to_text(message.get("content"))})
            elif role == "assistant":
                text = _content_to_text(message.get("content"))
                raw_tool_calls = message.get("tool_calls") or []
                if not isinstance(raw_tool_calls, (list, tuple)):
                    raise ProviderError("assistant 'tool_calls' must be a list", retryable=False)
                if text or not raw_tool_calls:
                    items.append({"role": "assistant", "content": text})
                for index, tool_call in enumerate(raw_tool_calls):
                    call_id, name, raw_arguments = _normalize_tool_call(tool_call, index)
                    arguments = self._parse_tool_arguments(
                        raw_arguments,
                        tool_call_id=call_id,
                        tool_name=name,
                    )
                    items.append(
                        {
                            "type": "function_call",
                            "call_id": call_id,
                            "name": name,
                            "arguments": json.dumps(arguments, ensure_ascii=False),
                        }
                    )
            elif role == "tool":
                call_id = message.get("tool_call_id")
                if call_id is None or str(call_id).strip() == "":
                    raise ProviderError("tool message is missing 'tool_call_id'", retryable=False)
                items.append(
                    {
                        "type": "function_call_output",
                        "call_id": str(call_id),
                        "output": _content_to_text(message.get("content")),
                    }
                )
            else:
                raise ProviderError(f"Unsupported message role: {role!r}", retryable=False)
        return items

    def _build_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        *,
        system: str | None,
        max_tokens: int | None,
        temperature: float | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "input": self._responses_input(messages),
        }
        if system is not None:
            payload["instructions"] = _content_to_text(system)
        if tools:
            converted_tools: list[dict[str, Any]] = []
            for tool in tools:
                name, description, schema = _tool_spec(tool)
                converted_tools.append(
                    {
                        "type": "function",
                        "name": name,
                        "description": description,
                        "parameters": schema,
                    }
                )
            payload["tools"] = converted_tools
        if max_tokens is not None:
            payload["max_output_tokens"] = max_tokens
        if temperature is not None:
            payload["temperature"] = temperature

        store_quirk = self.quirks.get("store")
        if isinstance(store_quirk, bool):
            payload["store"] = store_quirk
        elif store_quirk is None and any(
            bool(self.quirks.get(flag)) for flag in ("store_false", "disable_store", "no_store")
        ):
            payload["store"] = False

        self._apply_omit_fields(payload)
        return payload

    def _parse_response(self, raw: dict[str, Any]) -> LLMResponse:
        if raw.get("error"):
            raw_message = _extract_error_message("", raw)
            raise ProviderError(
                f"{self.name} response error: {_truncate(self._sanitize_text(raw_message), 1500)}",
                status=None,
                retryable=False,
                details={"response": raw},
            )

        output = raw.get("output")
        fallback_text = raw.get("output_text") if isinstance(raw.get("output_text"), str) else None
        if output is None:
            if fallback_text is not None:
                output = []
            else:
                raise ProviderError(
                    f"{self.name} response is missing an 'output' list",
                    status=None,
                    retryable=False,
                    details={"response": raw},
                )
        if not isinstance(output, list):
            raise ProviderError(
                f"{self.name} response 'output' must be a list",
                status=None,
                retryable=False,
                details={"response": raw},
            )

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for index, item in enumerate(output):
            if not isinstance(item, dict):
                continue
            item_type = item.get("type")
            if item_type == "message":
                content = item.get("content")
                if isinstance(content, str):
                    text_parts.append(content)
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, str):
                            text_parts.append(part)
                        elif isinstance(part, dict) and part.get("type") in (
                            "output_text",
                            "text",
                            "input_text",
                        ):
                            part_text = part.get("text")
                            if isinstance(part_text, str):
                                text_parts.append(part_text)
                            elif part_text is not None:
                                text_parts.append(str(part_text))
            elif item_type == "output_text":
                part_text = item.get("text")
                if isinstance(part_text, str):
                    text_parts.append(part_text)
            elif item_type == "function_call":
                call_id = item.get("call_id")
                if call_id is None or str(call_id).strip() == "":
                    call_id = item.get("id")
                if call_id is None or str(call_id).strip() == "":
                    call_id = f"call_{index + 1}"
                name = item.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise ProviderError(
                        f"{self.name} function_call item is missing a non-empty 'name'",
                        status=None,
                        retryable=False,
                        details={"item": item},
                    )
                arguments = self._parse_tool_arguments(
                    item.get("arguments"),
                    tool_call_id=str(call_id),
                    tool_name=name,
                )
                tool_calls.append(ToolCall(id=str(call_id), name=name, arguments=arguments))

        text = "".join(text_parts)
        if not text and fallback_text is not None:
            text = fallback_text

        finish_reason = raw.get("status")
        if finish_reason is None:
            finish_reason = raw.get("finish_reason")
        if finish_reason is not None and not isinstance(finish_reason, str):
            finish_reason = str(finish_reason)
        usage = raw.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            raw=raw,
            usage=usage,
        )


class AnthropicProvider(_HTTPProvider):
    """Native Anthropic Messages API adapter.

    ``base_url`` must include the version prefix (for example
    ``https://api.anthropic.com/v1``); requests go to ``{base_url}/messages``.
    """

    _ENDPOINT_PATH = "/messages"
    _DEFAULT_KIND = "anthropic"
    _PROTOCOL = "anthropic_messages"

    def __init__(self, profile: dict[str, Any], *, timeout_s: float = 120.0) -> None:
        super().__init__(profile, timeout_s=timeout_s)
        raw_version = (
            profile.get("anthropic_version")
            or profile.get("version")
            or self.quirks.get("anthropic_version")
            or _ANTHROPIC_DEFAULT_VERSION
        )
        self.anthropic_version = str(raw_version)

    def _request_headers(self) -> dict[str, str]:
        headers = {
            "content-type": "application/json",
            "accept": "application/json",
            "anthropic-version": self.anthropic_version,
        }
        headers = _merge_headers(headers, self._custom_headers)
        if self._api_key:
            _set_header(headers, "x-api-key", self._api_key)
        return headers

    def _anthropic_messages(
        self,
        messages: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[str]]:
        converted: list[dict[str, Any]] = []
        lifted_system: list[str] = []
        last_was_tool = False

        for message in messages:
            if not isinstance(message, dict):
                raise ProviderError("each message must be a dict", retryable=False)
            role = message.get("role")
            if role in ("system", "developer"):
                lifted_system.append(_content_to_text(message.get("content")))
                last_was_tool = False
                continue

            if role == "user":
                last_was_tool = False
                _append_anthropic_message(
                    converted,
                    {"role": "user", "content": _content_to_text(message.get("content"))},
                )
            elif role == "assistant":
                last_was_tool = False
                text = _content_to_text(message.get("content"))
                raw_tool_calls = message.get("tool_calls") or []
                if not isinstance(raw_tool_calls, (list, tuple)):
                    raise ProviderError("assistant 'tool_calls' must be a list", retryable=False)
                if raw_tool_calls:
                    blocks: list[dict[str, Any]] = []
                    if text:
                        blocks.append({"type": "text", "text": text})
                    for index, tool_call in enumerate(raw_tool_calls):
                        call_id, name, raw_arguments = _normalize_tool_call(tool_call, index)
                        arguments = self._parse_tool_arguments(
                            raw_arguments,
                            tool_call_id=call_id,
                            tool_name=name,
                        )
                        blocks.append(
                            {
                                "type": "tool_use",
                                "id": call_id,
                                "name": name,
                                "input": arguments,
                            }
                        )
                    _append_anthropic_message(
                        converted,
                        {"role": "assistant", "content": blocks},
                    )
                else:
                    _append_anthropic_message(
                        converted,
                        {"role": "assistant", "content": text},
                    )
            elif role == "tool":
                call_id = message.get("tool_call_id")
                if call_id is None or str(call_id).strip() == "":
                    raise ProviderError("tool message is missing 'tool_call_id'", retryable=False)
                tool_result = {
                    "type": "tool_result",
                    "tool_use_id": str(call_id),
                    "content": _content_to_text(message.get("content")),
                }
                if last_was_tool and converted and converted[-1].get("role") == "user":
                    existing = converted[-1].get("content")
                    if not isinstance(existing, list):
                        existing = _anthropic_content_blocks(existing)
                    existing.append(tool_result)
                    converted[-1]["content"] = existing
                else:
                    _append_anthropic_message(
                        converted,
                        {"role": "user", "content": [tool_result]},
                    )
                last_was_tool = True
            else:
                raise ProviderError(f"Unsupported message role: {role!r}", retryable=False)

        return converted, lifted_system

    def _build_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        *,
        system: str | None,
        max_tokens: int | None,
        temperature: float | None,
    ) -> dict[str, Any]:
        anthropic_messages, lifted_system = self._anthropic_messages(messages)

        system_parts: list[str] = []
        if system is not None:
            system_text = _content_to_text(system)
            if system_text:
                system_parts.append(system_text)
        system_parts.extend(part for part in lifted_system if part)

        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": _ANTHROPIC_DEFAULT_MAX_TOKENS if max_tokens is None else max_tokens,
            "messages": anthropic_messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if tools:
            converted_tools: list[dict[str, Any]] = []
            for tool in tools:
                name, description, schema = _tool_spec(tool)
                converted_tools.append(
                    {
                        "name": name,
                        "description": description,
                        "input_schema": schema,
                    }
                )
            payload["tools"] = converted_tools
        if temperature is not None:
            payload["temperature"] = temperature
        self._apply_omit_fields(payload)
        return payload

    def _parse_response(self, raw: dict[str, Any]) -> LLMResponse:
        if raw.get("type") == "error" or (raw.get("error") and raw.get("content") is None):
            raw_message = _extract_error_message("", raw)
            raise ProviderError(
                f"{self.name} response error: {_truncate(self._sanitize_text(raw_message), 1500)}",
                status=None,
                retryable=False,
                details={"response": raw},
            )

        content = raw.get("content")
        if not isinstance(content, list):
            raise ProviderError(
                f"{self.name} response is missing a 'content' list",
                status=None,
                retryable=False,
                details={"response": raw},
            )

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for index, block in enumerate(content):
            if not isinstance(block, dict):
                continue
            block_type = block.get("type")
            if block_type == "text":
                text = block.get("text")
                if isinstance(text, str):
                    text_parts.append(text)
                elif text is not None:
                    text_parts.append(str(text))
            elif block_type == "tool_use":
                call_id = block.get("id")
                if call_id is None or str(call_id).strip() == "":
                    call_id = f"call_{index + 1}"
                name = block.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise ProviderError(
                        f"{self.name} tool_use block is missing a non-empty 'name'",
                        status=None,
                        retryable=False,
                        details={"block": block},
                    )
                arguments = self._parse_tool_arguments(
                    block.get("input"),
                    tool_call_id=str(call_id),
                    tool_name=name,
                )
                tool_calls.append(ToolCall(id=str(call_id), name=name, arguments=arguments))
            # Thinking/redacted_thinking and unknown blocks stay in raw only.

        finish_reason = raw.get("stop_reason")
        if finish_reason is None:
            finish_reason = raw.get("finish_reason")
        if finish_reason is not None and not isinstance(finish_reason, str):
            finish_reason = str(finish_reason)
        usage = raw.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        return LLMResponse(
            text="".join(text_parts),
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            raw=raw,
            usage=usage,
        )


# ---------------------------------------------------------------------------
# Deterministic offline provider
# ---------------------------------------------------------------------------


class MockProvider(Provider):
    """Deterministic provider for tests and offline demos.

    ``profile["script"]`` is a list of response dicts such as
    ``{"text": "...", "tool_calls": [{"id": "call_1", "name": "tool",
    "arguments": {...}}]}``.  Each ``chat`` call pops the next entry; once the
    script is exhausted a final text response is returned (configurable with
    ``final_text``/``exhausted_text``/``fallback_text``).  With
    ``profile["echo"] = True`` the provider always returns the most recent
    user message instead.  Every request is recorded in ``self.calls``.
    """

    def __init__(self, profile: dict[str, Any] | None = None, *, timeout_s: float = 120.0) -> None:
        if profile is None:
            profile = {}
        if not isinstance(profile, dict):
            raise ProviderError("profile must be a dict", retryable=False)
        self.name = str(profile.get("provider") or "mock").strip().lower() or "mock"
        model = profile.get("model")
        self.model = str(model).strip() if model is not None and str(model).strip() else "mock"
        self.timeout_s = _resolve_timeout(profile, timeout_s)
        raw_script = profile.get("script")
        if raw_script is None:
            raw_script = []
        if not isinstance(raw_script, (list, tuple)):
            raise ProviderError("profile 'script' must be a list of response dicts", retryable=False)
        self._script: list[Any] = list(raw_script)
        self._echo = bool(profile.get("echo", False))
        final_text = (
            profile.get("final_text")
            or profile.get("exhausted_text")
            or profile.get("fallback_text")
            or "Mock script exhausted."
        )
        self._final_text = str(final_text)
        self.default_max_tokens = profile.get("max_tokens")
        self.default_temperature = profile.get("temperature")
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        system: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> LLMResponse:
        if not isinstance(messages, (list, tuple)):
            raise ProviderError("messages must be a list", retryable=False)
        if tools is not None and not isinstance(tools, (list, tuple)):
            raise ProviderError("tools must be a list or None", retryable=False)
        effective_max_tokens = max_tokens if max_tokens is not None else self.default_max_tokens
        effective_temperature = temperature if temperature is not None else self.default_temperature
        message_list = list(messages)
        self.calls.append(
            {
                "messages": _snapshot(message_list),
                "tools": _snapshot(list(tools)) if tools is not None else None,
                "system": system,
                "max_tokens": effective_max_tokens,
                "temperature": effective_temperature,
                "model": self.model,
            }
        )

        if self._echo:
            for message in reversed(message_list):
                if isinstance(message, dict) and message.get("role") == "user":
                    return LLMResponse(text=_content_to_text(message.get("content")), finish_reason="stop")
            return LLMResponse(text="", finish_reason="stop")

        if self._script:
            return self._make_response(self._script.pop(0))
        return LLMResponse(text=self._final_text, finish_reason="stop")

    def _make_response(self, item: Any) -> LLMResponse:
        if isinstance(item, LLMResponse):
            return item
        if not isinstance(item, dict):
            raise ProviderError("mock script entries must be dicts or LLMResponse", retryable=False)
        raw_text = item.get("text", "")
        text = "" if raw_text is None else str(raw_text)
        raw_tool_calls = item.get("tool_calls") or []
        if not isinstance(raw_tool_calls, (list, tuple)):
            raise ProviderError("mock script 'tool_calls' must be a list", retryable=False)
        tool_calls: list[ToolCall] = []
        for index, raw_tool_call in enumerate(raw_tool_calls):
            call_id, name, raw_arguments = _normalize_tool_call(raw_tool_call, index)
            try:
                arguments = _coerce_arguments(raw_arguments)
            except ProviderError as exc:
                details = dict(exc.details) if isinstance(exc.details, dict) else {}
                details.update({"tool_call_id": call_id, "tool_name": name})
                raise ProviderError(
                    "invalid tool arguments in mock script",
                    retryable=False,
                    details=details,
                ) from None
            tool_calls.append(ToolCall(id=call_id, name=name, arguments=arguments))
        finish_reason = item.get("finish_reason")
        if finish_reason is None:
            finish_reason = "tool_calls" if tool_calls else "stop"
        usage = item.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        raw = item.get("raw")
        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            raw=raw if isinstance(raw, dict) else None,
            usage=dict(usage),
        )


# Backwards/forwards friendly alias: scripted profiles use the same behavior.
ScriptedProvider = MockProvider


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def create_provider(profile: dict[str, Any], *, timeout_s: float = 120.0) -> Provider:
    """Create the appropriate provider adapter for ``profile``.

    Supported ``provider`` values: ``openai``, ``openai_compatible``,
    ``anthropic``, ``ollama``, ``lmstudio``, ``mock`` and ``scripted``.
    ``protocol`` defaults to ``chat_completions`` for OpenAI-family providers
    and ``anthropic_messages`` for Anthropic.  ``openai`` defaults to
    ``https://api.openai.com/v1``, ``ollama`` to ``http://localhost:11434/v1``,
    ``lmstudio`` to ``http://localhost:1234/v1`` and ``anthropic`` to
    ``https://api.anthropic.com/v1``.
    """
    if not isinstance(profile, dict):
        raise ProviderError("profile must be a dict", retryable=False)
    raw_provider = profile.get("provider")
    if not isinstance(raw_provider, str) or not raw_provider.strip():
        raise ProviderError("profile is missing a non-empty 'provider'", retryable=False)
    kind = raw_provider.strip().lower()

    if kind in ("mock", "scripted"):
        return MockProvider(profile, timeout_s=timeout_s)

    if kind == "anthropic":
        protocol = _resolve_protocol(profile, "anthropic_messages")
        if protocol != "anthropic_messages":
            raise ProviderError(
                f"Unsupported protocol '{protocol}' for provider 'anthropic' "
                "(expected 'anthropic_messages')",
                retryable=False,
            )
        return AnthropicProvider(profile, timeout_s=timeout_s)

    if kind in ("openai", "openai_compatible", "ollama", "lmstudio"):
        protocol = _resolve_protocol(profile, "chat_completions")
        if protocol == "chat_completions":
            return OpenAICompatibleProvider(profile, timeout_s=timeout_s)
        if protocol == "responses":
            return OpenAIResponsesProvider(profile, timeout_s=timeout_s)
        raise ProviderError(
            f"Unsupported protocol '{protocol}' for provider '{kind}' "
            "(expected 'chat_completions' or 'responses')",
            retryable=False,
        )

    raise ProviderError(f"Unsupported provider '{raw_provider}'", retryable=False)
