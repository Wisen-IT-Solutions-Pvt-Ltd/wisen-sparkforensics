"""The optional AI assistant is off by default, needs explicit authorization per request, sees only
redacted, fenced evidence, and its notes are kept apart from the evidence.

This example uses an offline stand-in provider. With the ``[ai]`` extra and credentials, set
``config.ai.provider = "anthropic"`` (default model claude-opus-5-5) instead.
"""

from _common import REAL
from wisen_sparkforensics import EventLogInvestigator, ForensicsConfig
from wisen_sparkforensics.exceptions import AuthorizationRequiredError
from wisen_sparkforensics.providers.assistant import InvestigationAssistant
from wisen_sparkforensics.providers.base import AIRequest, AIResponse


class OfflineProvider:
    name, model = "offline-demo", "none"

    def complete(self, request: AIRequest) -> AIResponse:
        print(f"--- request: {len(request.user)} characters of redacted, fenced context ---")
        print(request.user[:300], "...")
        fields = {
            k: (["(offline demo)"] if "list" in str(v.annotation) else "(offline demo)")
            for k, v in request.schema.model_fields.items()
        }
        return AIResponse(request.schema.model_validate(fields), self.model)


incident = EventLogInvestigator().investigate(REAL / "udf-failure.jsonl.gz")
config = ForensicsConfig()
try:
    InvestigationAssistant(config, provider=OfflineProvider()).ask(incident, "explain-exception", authorized=True)
except AuthorizationRequiredError as exc:
    print("disabled by default:", exc)

config.ai.enabled = True
note = InvestigationAssistant(config, provider=OfflineProvider()).ask(incident, "explain-exception", authorized=True)
print(note.disclaimer)
