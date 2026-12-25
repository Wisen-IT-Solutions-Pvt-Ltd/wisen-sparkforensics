"""Settings. Every limit has a safe default; load overrides from YAML with :meth:`ForensicsConfig.from_yaml`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .exceptions import ConfigurationError
from .models.common import Mode

GIB = 1024**3
MIB = 1024**2


class Limits(BaseModel):
    """Bounds on memory, storage and time. Reaching one marks the investigation partial."""

    model_config = ConfigDict(extra="forbid")

    max_eventlog_bytes: int = Field(64 * GIB, description="Uncompressed bytes read per event log.")
    max_line_bytes: int = Field(128 * MIB, description="Largest single event (SQL events with big plans).")
    max_events: int | None = Field(None, description="Stop after this many events (None = no limit).")
    max_task_failures: int = Field(5000, description="Failed task attempts kept with full detail.")
    max_task_samples_per_stage: int = Field(2000, description="Reservoir size for task quantiles per stage.")
    max_slow_tasks_per_stage: int = Field(20, description="Slowest tasks kept per stage.")
    max_partitions_tracked: int = Field(10000, description="Failed partitions tracked per stage.")
    max_executors_tracked_per_stage: int = Field(2000, description="Executors tracked per stage.")
    max_sql_plans: int = Field(2000, description="SQL executions whose plan operators are kept.")
    max_sql_operators: int = Field(2000, description="Operators kept per SQL plan.")
    max_streaming_progress: int = Field(2000, description="Progress events kept per streaming query.")
    max_stack_trace_chars: int = Field(20000, description="Characters kept per stack trace.")
    max_unknown_event_samples: int = Field(3, description="Raw samples kept per unknown event type.")
    max_log_bytes: int = Field(4 * GIB, description="Bytes read per text log file.")
    max_log_records: int = Field(20000, description="Matched log records kept per log source.")
    max_evidence: int = Field(50000, description="Evidence records per investigation.")
    max_timeline_events: int = Field(20000, description="Timeline events kept.")
    max_json_bytes: int = Field(512 * MIB, description="Largest JSON document read (incident, progress, bundle part).")
    max_archive_bytes: int = Field(4 * GIB, description="Total uncompressed size of a bundle.")
    max_archive_members: int = Field(10000, description="Files in a bundle.")
    max_compression_ratio: float = Field(200.0, description="Reject archive members compressed more than this.")
    investigation_timeout_s: float | None = Field(None, description="Wall-clock budget for one investigation.")
    max_storage_bytes: int = Field(2 * GIB, description="Disk budget for task indexes and bundles written.")


class RedactionSettings(BaseModel):
    """What is masked before evidence is stored, reported or exported. Credentials and tokens are
    always masked while redaction is enabled; the switches below cover the rest."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(True, description="Master switch. Turn off only for data that never leaves your machine.")
    redact_emails: bool = Field(True, description="Mask email addresses.")
    redact_hosts: bool = Field(False, description="Mask IPv4 addresses (host names are kept for correlation).")
    redact_paths: bool = Field(
        False, description="Mask storage URIs (s3a://, abfss://, hdfs://, ...) and absolute data/home paths."
    )
    redact_sql_literals: bool = Field(True, description="Replace string and number literals in SQL text.")
    redact_pii: bool = Field(True, description="Mask card numbers, phone numbers and national-id-like patterns.")
    extra_key_patterns: list[str] = Field(
        default_factory=list, description="Extra regexes for configuration keys whose values are secret."
    )
    extra_value_patterns: list[str] = Field(default_factory=list, description="Extra regexes masked in any text.")


class DashboardSettings(BaseModel):
    """The local web dashboard (``[dashboard]`` extra)."""

    model_config = ConfigDict(extra="forbid")

    host: str = Field("127.0.0.1", description="Bind address. Loopback by default.")
    port: int = Field(8765, description="TCP port.")
    allow_remote: bool = Field(
        False, description="Required, together with auth_token, to bind to a non-loopback address."
    )
    auth_token: str | None = Field(
        None, description="Bearer token for API requests; set it from SPARKFORENSICS_DASHBOARD_TOKEN, not in files."
    )


class AISettings(BaseModel):
    """The optional AI investigation assistant (``[ai]`` extra). Off unless enabled, and every request
    also needs ``authorized=True``."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(False, description="Allow assistant requests at all.")
    provider: str | None = Field(
        None,
        description="anthropic, openai, openai-compatible, offline, or a name registered by an ai-providers plugin.",
    )
    model: str | None = Field(
        None, description="Model id. Anthropic defaults to claude-opus-5-5; OpenAI has no default."
    )
    base_url: str | None = Field(None, description="Endpoint for an OpenAI-compatible server or a proxy.")
    api_key_env: str | None = Field(
        None, description="Name of the environment variable holding the key (the key itself is never configured)."
    )
    max_input_tokens: int = Field(12000, description="Budget for the redacted evidence sent per request.")
    max_output_tokens: int = Field(1500, description="Maximum tokens in one answer.")
    max_requests: int = Field(5, description="Requests allowed per assistant session.")
    timeout_s: float = Field(60.0, description="Per-request timeout.")
    max_retries: int = Field(2, description="Retries of transient errors, done by the provider SDK.")


class ForensicsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode = Field(Mode.OFFLINE, description="Operating mode; see `sparkforensics modes`.")
    limits: Limits = Field(default_factory=Limits)
    redaction: RedactionSettings = Field(default_factory=RedactionSettings)
    dashboard: DashboardSettings = Field(default_factory=DashboardSettings)
    ai: AISettings = Field(default_factory=AISettings)
    clock_skew_tolerance_ms: int = Field(5000, description="Tolerance when ordering events from different clocks.")
    rule_params: dict[str, dict[str, Any]] = Field(
        default_factory=dict, description="Per-rule parameter overrides, e.g. {'SKEW001': {'min_ratio': 8}}."
    )
    suppressed_rules: list[str] = Field(default_factory=list, description="Rule ids never evaluated.")
    policy_files: list[str] = Field(default_factory=list, description="YAML policies loaded for every investigation.")
    custom_categories: dict[str, dict[str, Any]] = Field(
        default_factory=dict, description="Organization categories: label, parent category and hypotheses."
    )
    knowledge_base: str | None = Field(None, description="SQLite knowledge base used for similar-incident lookup.")
    load_plugins: bool = Field(False, description="Load entry-point plugins (they run local code; not sandboxed).")
    keep_execution_model: bool = Field(True, description="Keep the parsed execution model in the incident.")
    environment: str | None = Field(None, description="Environment name (e.g. prod) for environment-specific policies.")

    @classmethod
    def from_yaml(cls, path: str | Path) -> ForensicsConfig:
        from .security.safe_io import safe_load_yaml

        data = safe_load_yaml(Path(path))
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ConfigurationError(f"{path}: expected a mapping at the top level")
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ForensicsConfig:
        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise ConfigurationError(f"invalid configuration: {exc}") from exc
