"""Provider-independent interface for the optional AI investigation assistant."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from pydantic import BaseModel

from ..exceptions import ProviderError


@dataclass
class AIRequest:
    task: str
    system: str
    user: str
    schema: type[BaseModel]
    max_output_tokens: int


@dataclass
class AIResponse:
    data: BaseModel
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    raw: dict[str, Any] = field(default_factory=dict)


class AIProvider(Protocol):
    name: str
    model: str

    def complete(self, request: AIRequest) -> AIResponse: ...


@dataclass
class Budget:
    """Request and token budgets for one assistant session. Exceeding one raises ProviderError."""

    max_requests: int
    max_input_tokens: int
    max_output_tokens: int
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0

    @staticmethod
    def estimate_tokens(text: str) -> int:
        # conservative estimate (about 3.5 characters per token) used before sending
        return int(len(text) / 3.5) + 1

    def check(self, request: AIRequest) -> None:
        if self.requests >= self.max_requests:
            raise ProviderError(f"AI request budget spent ({self.max_requests} requests)")
        est = self.estimate_tokens(request.system + request.user)
        if est > self.max_input_tokens:
            raise ProviderError(f"prompt of ~{est} tokens exceeds the input budget of {self.max_input_tokens}")

    def record(self, resp: AIResponse) -> None:
        self.requests += 1
        self.input_tokens += resp.input_tokens
        self.output_tokens += resp.output_tokens


def validate(schema: type[BaseModel], text: str) -> BaseModel:
    try:
        return schema.model_validate_json(text)
    except Exception as exc:
        raise ProviderError(f"AI output did not match the expected structure: {exc}") from exc
