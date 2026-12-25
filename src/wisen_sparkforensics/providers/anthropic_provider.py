"""Anthropic Claude provider (official ``anthropic`` SDK, ``[ai]`` extra).

Uses the Messages API with structured output (``output_config.format`` JSON schema built from the
task's Pydantic model) and validates the result locally. Server-side refusal fallbacks are
enabled (``fallbacks="default"``). Credentials resolve the SDK's usual way (``ANTHROPIC_API_KEY``,
``ANTHROPIC_AUTH_TOKEN`` or an ``ant auth login`` profile) unless ``api_key_env`` names a variable.
The SDK retries transient errors itself (``max_retries``).
"""

from __future__ import annotations

import os
from typing import Any

from ..exceptions import OptionalDependencyError, ProviderError
from .base import AIRequest, AIResponse, validate

DEFAULT_MODEL = "claude-opus-5-5"


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        *,
        model: str | None = None,
        api_key_env: str | None = None,
        timeout_s: float = 60.0,
        max_retries: int = 2,
        effort: str = "medium",
        base_url: str | None = None,
    ) -> None:
        try:
            import anthropic
        except ImportError as exc:
            raise OptionalDependencyError("The Anthropic AI provider", "ai", "anthropic") from exc
        self._anthropic = anthropic
        kwargs: dict[str, Any] = {"timeout": timeout_s, "max_retries": max_retries}
        if api_key_env:
            key = os.environ.get(api_key_env)
            if not key:
                raise ProviderError(f"environment variable {api_key_env} is not set")
            kwargs["api_key"] = key
        if base_url:
            kwargs["base_url"] = base_url
        self.client = anthropic.Anthropic(**kwargs)
        self.model = model or DEFAULT_MODEL
        self.effort = effort

    def complete(self, request: AIRequest) -> AIResponse:
        schema = request.schema.model_json_schema()
        a = self._anthropic
        # Typed as Any: the SDK's TypedDict params are checked by the API, and pinning them here would
        # tie this module to one SDK release's type stubs.
        messages: Any = [{"role": "user", "content": request.user}]
        output_config: Any = {"effort": self.effort, "format": {"type": "json_schema", "schema": schema}}
        try:
            resp = self.client.beta.messages.create(
                model=self.model,
                max_tokens=request.max_output_tokens,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                system=request.system,
                messages=messages,
                output_config=output_config,
            )
        except a.RateLimitError as exc:
            raise ProviderError(f"Anthropic rate limit reached after retries: {exc}") from exc
        except a.APIStatusError as exc:
            raise ProviderError(f"Anthropic API error {exc.status_code}: {exc.message}") from exc
        except a.APIConnectionError as exc:
            raise ProviderError(f"cannot reach the Anthropic API: {exc}") from exc
        if resp.stop_reason == "refusal":
            raise ProviderError("the model declined this request")
        if resp.stop_reason == "max_tokens":
            raise ProviderError("the response hit max_output_tokens before it was complete; raise ai.max_output_tokens")
        text = next((b.text for b in resp.content if b.type == "text"), "")
        data = validate(request.schema, text)
        return AIResponse(
            data=data, model=resp.model, input_tokens=resp.usage.input_tokens, output_tokens=resp.usage.output_tokens
        )
