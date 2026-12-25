# AI assistant

An optional helper that explains an investigation in prose. It is **off by default**. Every
deterministic result (findings, hypotheses, confidence, recommendations) is produced without it,
and it never changes them.

```bash
pip install "wisen-sparkforensics[ai]"
```

```python
from wisen_sparkforensics import ForensicsConfig
from wisen_sparkforensics.providers.assistant import InvestigationAssistant

config = ForensicsConfig()
config.ai.enabled = True
config.ai.provider = "anthropic"            # default model: claude-opus-5-5

note = InvestigationAssistant(config).ask(incident, "explain-hypotheses", authorized=True, question="Why executor 7?")
print(note.disclaimer)                       # "AI-generated ..."
print(note.content)
```

## Tasks

`explain-exception`, `summarize-timeline`, `explain-hypotheses`, `suggest-evidence`,
`explain-config`, `remediation`, `summarize-history`, `postmortem` and `stakeholder`
(`providers.assistant.TASKS`). Each task has a fixed
output schema. The answer is validated against that schema, and output that does not validate
raises `ProviderError` rather than being shown.

## What is sent

- A system prompt that marks the evidence as untrusted data, never instructions.
- The incident summary, the hypotheses and a bounded selection of evidence records, redacted again
  with strict settings: paths and IP addresses are masked too. They are wrapped in an
  `<untrusted-evidence>` fence, and any closing tag inside the evidence is removed. Text that
  looks like an injection attempt ("ignore previous instructions") is flagged in the request.
- Never: raw log files, data samples, configuration secrets or the execution model.

## Controls

| Setting | Default | |
|---|---|---|
| `ai.enabled` | `False` | Master switch |
| `authorized=True` | required per call | Every request is an explicit decision |
| `ai.max_input_tokens` | 12000 | Evidence is trimmed to fit |
| `ai.max_output_tokens` | 1500 | |
| `ai.max_requests` | 5 | Per assistant session |
| `ai.api_key_env` | SDK default | The name of the variable that holds the key; keys are never stored in configuration |

## Providers

- **Anthropic** (`provider: anthropic`) uses the Messages API with structured output and
  server-side refusal fallbacks. A refusal or a truncated answer raises `ProviderError`.
  Credentials resolve the SDK's way: `ANTHROPIC_API_KEY`, or an `ant auth login` profile.
- **OpenAI** (`provider: openai`) and **OpenAI-compatible servers** (`provider: openai-compatible`
  with `ai.base_url`) need `ai.model`; no default model is assumed.
- Any object with `name`, `model` and `complete(request) -> AIResponse` can be passed as
  `InvestigationAssistant(config, provider=...)`, for example a client for an internal gateway.
  `provider: offline` returns placeholder answers, for testing the flow without a network.
- Plugins with the `ai-providers` capability register factories by name
  (`registry.ai_providers["acme-gateway"] = factory`). Set `provider: acme-gateway` and
  `load_plugins: true` to use one; the factory is called with the AI settings.

Notes are stored in `incident.ai_notes`, separate from the evidence. They are labelled
AI-generated in every report.
