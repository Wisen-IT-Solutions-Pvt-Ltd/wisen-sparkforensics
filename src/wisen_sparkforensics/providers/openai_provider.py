"""OpenAI and OpenAI-compatible providers (official ``openai`` SDK, ``[ai]`` extra).

There is no default model: set ``ai.model`` to a model your endpoint serves. For an
OpenAI-compatible server set ``ai.base_url``. Output is requested as a JSON object and
validated locally against the task's schema.
"""

from __future__ import annotations

import json
import os
from typing import Any

from ..exceptions import OptionalDependencyError, ProviderError
from .base import AIRequest, AIResponse, validate


class OpenAIProvider:
    name = "openai"

    def __init__(
        self,
        *,
        model: str | None,
        api_key_env: str | None = None,
        base_url: str | None = None,
        timeout_s: float = 60.0,
        max_retries: int = 2,
    ) -> None:
        if not model:
            raise ProviderError("set ai.model for the OpenAI provider (no default is assumed)")
        try:
            import openai
        except ImportError as exc:
            raise OptionalDependencyError("The OpenAI AI provider", "ai", "openai") from exc
        self._openai = openai
        kwargs: dict[str, Any] = {"timeout": timeout_s, "max_retries": max_retries}
        env = api_key_env or "OPENAI_API_KEY"
        key = os.environ.get(env)
        if key:
            kwargs["api_key"] = key
        elif base_url is None:
            raise ProviderError(f"environment variable {env} is not set")
        else:
            kwargs["api_key"] = "not-needed"
        if base_url:
            kwargs["base_url"] = base_url
            self.name = "openai-compatible"
        self.client = openai.OpenAI(**kwargs)
        self.model = model

    def complete(self, request: AIRequest) -> AIResponse:
        schema = json.dumps(request.schema.model_json_schema())
        o = self._openai
        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                max_tokens=request.max_output_tokens,
                response_format={"type": "json_object"},
                messages=[
                    {
                        "role": "system",
                        "content": request.system + "\nReturn only a JSON object matching this JSON Schema:\n" + schema,
                    },
                    {"role": "user", "content": request.user},
                ],
            )
        except o.APIStatusError as exc:
            raise ProviderError(f"OpenAI API error {exc.status_code}: {exc}") from exc
        except o.APIConnectionError as exc:
            raise ProviderError(f"cannot reach the OpenAI endpoint: {exc}") from exc
        choice = resp.choices[0]
        if choice.finish_reason == "length":
            raise ProviderError("the response hit max_output_tokens before it was complete")
        data = validate(request.schema, choice.message.content or "")
        usage = resp.usage
        return AIResponse(
            data=data,
            model=resp.model,
            input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            output_tokens=getattr(usage, "completion_tokens", 0) or 0,
        )
