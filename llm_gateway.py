from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .credentials import resolve_llm_api_key
from .invocation_control import BudgetExceeded, InvocationControl
from typing import Any


class LLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class LLMConfig:
    base_url: str
    api_key: str | None = None
    model: str = "gpt-4o-mini"
    timeout_seconds: float = 45.0
    max_response_bytes: int = 2_000_000
    max_output_tokens: int = 1200
    runtime_database: str = ""
    daily_token_limit: int = field(default_factory=lambda: int(os.getenv("CSASF_DAILY_TOKEN_LIMIT", "150000")))
    provider_name: str = "openai-compatible"

    @classmethod
    def from_env(cls) -> "LLMConfig":
        return cls(
            base_url=os.getenv("CSASF_LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
            api_key=None,
            model=os.getenv("CSASF_LLM_MODEL", "gpt-4o-mini"),
            timeout_seconds=float(os.getenv("CSASF_LLM_TIMEOUT", "45")),
            runtime_database=os.getenv("CSASF_RUNTIME_DB", str(Path(os.getenv("CSASF_HOME", "~/.csasf")).expanduser() / "runtime.sqlite3")),
            daily_token_limit=int(os.getenv("CSASF_DAILY_TOKEN_LIMIT", "150000")),
        )


class OpenAICompatibleGateway:
    """Minimal Chat Completions adapter; no third-party SDK or shell access."""

    def __init__(self, config: LLMConfig):
        self.config = config
        # Only the Gateway resolves systemd credentials. Callers may inject a key
        # explicitly in tests, but production call sites pass None.
        self._api_key = resolve_llm_api_key() if config.api_key is None else config.api_key
        self.last_usage: dict[str, int] = {}
        runtime_db = config.runtime_database or os.getenv(
            "CSASF_RUNTIME_DB",
            str(Path(os.getenv("CSASF_HOME", "~/.csasf")).expanduser() / "runtime.sqlite3"),
        )
        self.control = (InvocationControl(Path(runtime_db), daily_token_limit=config.daily_token_limit)
                        if self._api_key else None)

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        if not self._api_key:
            raise LLMError("systemd credential llm_api_key is not configured")
        if not self.config.base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise LLMError("LLM endpoint must use HTTPS (HTTP is allowed only for loopback)")
        body = {
            "model": self.config.model,
            "messages": messages,
            "temperature": 0.1,
            "max_tokens": self.config.max_output_tokens,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        payload = json.dumps(body).encode("utf-8")
        request_started = time.monotonic()
        reserved_tokens = max(1, len(json.dumps(messages, ensure_ascii=False)) // 3) + self.config.max_output_tokens
        invocation_id = None
        if self.control:
            try:
                invocation_id = self.control.begin(provider=self.config.provider_name, model=self.config.model,
                                                   request={"base_url": self.config.base_url, "body": body},
                                                   reserve_tokens=reserved_tokens)
            except BudgetExceeded as exc:
                raise LLMError(str(exc)) from exc
        request = urllib.request.Request(
            self.config.base_url + "/chat/completions", data=payload,
            headers={"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout_seconds) as response:
                raw = response.read(self.config.max_response_bytes + 1)
            if len(raw) > self.config.max_response_bytes:
                raise LLMError("LLM response exceeds configured size limit")
            result = json.loads(raw.decode("utf-8"))
            message = result["choices"][0]["message"]
            if not isinstance(message, dict):
                raise ValueError("message is not an object")
            usage = result.get("usage") or {}
            self.last_usage = {key: int(usage.get(key, 0) or 0) for key in ("prompt_tokens", "completion_tokens", "total_tokens")}
            if self.last_usage["prompt_tokens"] <= 0:
                self.last_usage["prompt_tokens"] = max(1, len(json.dumps(messages, ensure_ascii=False)) // 3)
            if self.last_usage["completion_tokens"] <= 0:
                self.last_usage["completion_tokens"] = max(1, len(json.dumps(message, ensure_ascii=False)) // 3)
            if self.last_usage["total_tokens"] <= 0:
                self.last_usage["total_tokens"] = self.last_usage["prompt_tokens"] + self.last_usage["completion_tokens"]
            if invocation_id:
                self.control.finish(invocation_id, prompt_tokens=self.last_usage["prompt_tokens"],
                                     completion_tokens=self.last_usage["completion_tokens"],
                                     duration_ms=int((time.monotonic() - request_started) * 1000))
            return message
        except LLMError as exc:
            if invocation_id:
                self.control.finish(invocation_id, duration_ms=int((time.monotonic() - request_started) * 1000), error=exc)
            raise
        except urllib.error.HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", "replace")
            if invocation_id:
                self.control.finish(invocation_id, duration_ms=int((time.monotonic() - request_started) * 1000), error=exc)
            raise LLMError(f"LLM provider returned HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if invocation_id:
                self.control.finish(invocation_id, duration_ms=int((time.monotonic() - request_started) * 1000), error=exc)
            raise LLMError(f"LLM provider connection failed: {exc}") from exc
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
            if invocation_id:
                self.control.finish(invocation_id, duration_ms=int((time.monotonic() - request_started) * 1000), error=exc)
            raise LLMError(f"Invalid LLM provider response: {exc}") from exc
