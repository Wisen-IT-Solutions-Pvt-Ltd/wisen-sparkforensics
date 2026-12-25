"""Everything an investigation can look at, gathered before analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..comparison.summary import RunSummary
from ..models.execution import ExecutionModel
from ..sources.gclog import GCLog
from ..sources.logs import LogSource
from ..sources.platform import PlatformEvidence


@dataclass
class UserException:
    text: str
    source: str = "user"
    scope: str = "driver"  # driver, executor
    time_ms: int | None = None


@dataclass
class InvestigationInputs:
    model: ExecutionModel = field(default_factory=ExecutionModel)
    logs: list[LogSource] = field(default_factory=list)
    gc_logs: list[GCLog] = field(default_factory=list)
    gc_log_roles: dict[str, str] = field(default_factory=dict)  # gc log name -> driver / executor:<id>
    platform: PlatformEvidence = field(default_factory=PlatformEvidence)
    baseline: RunSummary | None = None
    baseline_model: ExecutionModel | None = None
    history: list[RunSummary] = field(default_factory=list)
    env_snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)  # "current", "baseline", "executor:<n>"
    contract_results: list[dict[str, Any]] = field(default_factory=list)
    schema_diffs: list[dict[str, Any]] = field(default_factory=list)  # {"dataset", "diff": SchemaDiff.to_dict()}
    profiles: list[dict[str, Any]] = field(default_factory=list)  # key-distribution profiles (hot keys, null keys)
    trace: Any = None  # tracing.PipelineTrace
    optimizer_findings: list[dict[str, Any]] = field(default_factory=list)
    user_exceptions: list[UserException] = field(default_factory=list)
    has_event_source: bool = False

    def available(self) -> set[str]:
        m = self.model
        out: set[str] = set()
        if self.has_event_source or m.jobs or m.stages:
            out.add("events")
        if m.has("task-metrics"):
            out.add("tasks")
        if m.has("executor-lifecycle") or m.executors:
            out.add("executors")
        if m.environment.spark_properties:
            out.add("environment")
        if m.sql:
            out.add("sql")
        if m.streaming:
            out.add("streaming")
        if self.logs:
            out.add("logs")
        if self.gc_logs:
            out.add("gc")
        if self.platform.events:
            out.add("platform")
        if self.baseline is not None:
            out.add("baseline")
        if len(self.history) >= 3:
            out.add("history")
        if self.env_snapshots:
            out.add("env-snapshot")
        if self.contract_results or self.schema_diffs or self.profiles:
            out.add("profile")
        if self.trace is not None:
            out.add("trace")
        if (
            m.task_failures
            or m.failed_jobs
            or m.failed_stages
            or any(q.error_message for q in m.sql)
            or any(s.exception for s in m.streaming)
            or m.removed_executors
            or self.user_exceptions
            or any(r.stack for s in self.logs for r in s.records)
        ):
            out.add("exceptions")
        return out
