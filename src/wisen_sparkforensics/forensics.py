"""Public entry points. See README "Quick start" for the developer experience they implement."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .analyzers.executor import analyze_executors
from .analyzers.gc import analyze_gc_log
from .analyzers.memory import analyze_memory
from .analyzers.streaming import analyze_query
from .config import ForensicsConfig
from .eventlogs import discover
from .exceptions import EvidenceSourceError
from .investigation.engine import ForensicInvestigation
from .models.common import Category, Mode, Scope, Severity
from .models.incident import Incident
from .models.timeline import Timeline
from .sources.live import LiveSparkSource
from .utils.logging import get_logger

log = get_logger("forensics")
PathLike = str | Path


def _paths(x: PathLike | Iterable[PathLike] | None) -> list[PathLike]:
    if x is None:
        return []
    if isinstance(x, str | Path):
        return [x]
    return list(x)


def _builder(
    config: ForensicsConfig | None,
    kb: Any,
    *,
    event_log: PathLike | None = None,
    app_id: str | None = None,
    logs: Any = None,
    gc_logs: Any = None,
    platform: Any = None,
    streaming_progress: Any = None,
    baseline: Any = None,
    stack_traces: Iterable[str] = (),
    focus_task_ids: set[int] | None = None,
) -> ForensicInvestigation:
    inv = ForensicInvestigation(config, knowledge_base=kb)
    if event_log is not None:
        inv.add_event_log(event_log, app_id=app_id, focus_task_ids=focus_task_ids)
    for p in _paths(logs):
        inv.add_log(p)
    for p in _paths(gc_logs):
        inv.add_gc_log(p)
    for p in _paths(platform):
        inv.add_platform_events(p)
    for p in _paths(streaming_progress):
        inv.add_streaming_progress(p)
    for t in stack_traces:
        inv.add_stack_trace(t)
    if baseline is not None:
        inv.set_baseline(baseline)
    return inv


# ---------------------------------------------------------------------- application level
class EventLogInvestigator:
    """Offline investigation of an event log, with optional logs, GC logs, platform exports and a baseline."""

    def __init__(self, config: ForensicsConfig | None = None, *, knowledge_base: Any = None) -> None:
        self.config = config or ForensicsConfig()
        self.kb = knowledge_base

    def investigate(
        self,
        event_log: PathLike,
        *,
        app_id: str | None = None,
        logs: Any = None,
        gc_logs: Any = None,
        platform: Any = None,
        streaming_progress: Any = None,
        baseline: Any = None,
        stack_traces: Iterable[str] = (),
    ) -> Incident:
        inv = _builder(
            self.config,
            self.kb,
            event_log=event_log,
            app_id=app_id,
            logs=logs,
            gc_logs=gc_logs,
            platform=platform,
            streaming_progress=streaming_progress,
            baseline=baseline,
            stack_traces=stack_traces,
        )
        return inv.run()


class SparkForensics:
    """Investigate the current or another application from a live SparkSession (read-only by default).

    Sources, in order of preference: the live UI's REST API (current application), the History
    Server (``history_server``), an event-log directory (``event_log_dir``), and finally the live
    status snapshot (no task-level detail).
    """

    def __init__(
        self,
        spark: Any = None,
        *,
        config: ForensicsConfig | None = None,
        history_server: str | None = None,
        event_log_dir: PathLike | None = None,
        knowledge_base: Any = None,
        rest_transport: Any = None,
    ) -> None:
        self.spark = spark
        self.config = config or ForensicsConfig(mode=Mode.LIVE_READ_ONLY if spark is not None else Mode.OFFLINE)
        self.history_server = history_server
        self.event_log_dir = Path(event_log_dir) if event_log_dir else None
        self.kb = knowledge_base
        self.transport = rest_transport

    def _current_app(self) -> tuple[str | None, str | None]:
        if self.spark is None:
            return None, None
        snap = LiveSparkSource(self.spark).snapshot()
        return snap.app_id, snap.ui_url

    def _find_log(self, app_id: str) -> Path | None:
        if self.event_log_dir is None or not self.event_log_dir.exists():
            return None
        for src in discover(self.event_log_dir):
            if app_id in src.name:
                return src.files[0] if len(src.files) == 1 and not src.rolling else src.files[0].parent
        return None

    def builder(self, application_id: str | None = None) -> ForensicInvestigation:
        inv = ForensicInvestigation(self.config, knowledge_base=self.kb)
        current, ui = self._current_app()
        app = application_id or current
        if app is None:
            raise EvidenceSourceError("no application id given and no SparkSession to read it from")
        log_path = self._find_log(app)
        if log_path is not None:
            inv.add_event_log(log_path, app_id=app)
        elif app == current and ui:
            inv.add_rest(ui, app, transport=self.transport)
        elif self.history_server:
            inv.add_rest(self.history_server, app, transport=self.transport)
        elif app == current and self.spark is not None:
            src = LiveSparkSource(self.spark, redactor=inv.redactor)
            inv.add_model(src.model(), label="live status snapshot")
            inv.limitations.append(
                _limitation("live-snapshot", "only the live status snapshot was available (no REST API or event log)")
            )
        else:
            raise EvidenceSourceError(f"application {app}: no event log, History Server or live session available")
        return inv

    def investigate(
        self,
        application_id: str | None = None,
        *,
        logs: Any = None,
        gc_logs: Any = None,
        platform: Any = None,
        baseline: Any = None,
    ) -> Incident:
        inv = self.builder(application_id)
        for p in _paths(logs):
            inv.add_log(p)
        for p in _paths(gc_logs):
            inv.add_gc_log(p)
        for p in _paths(platform):
            inv.add_platform_events(p)
        if baseline is not None:
            inv.set_baseline(baseline)
        return inv.run()


def _limitation(code: str, message: str) -> Any:
    from .models.findings import Limitation

    return Limitation(code=code, message=message)


# ---------------------------------------------------------------------- focused reports
@dataclass
class FocusedReport:
    """A scoped view over an investigation (executor, stage, task, memory, streaming)."""

    incident: Incident
    scope: Scope
    target: str | None
    data: dict[str, Any] = field(default_factory=dict)
    categories: tuple[Category, ...] = ()

    def findings(self) -> list[Any]:
        out = []
        for f in self.incident.findings:
            comp_match = self.target is not None and any(str(v) == str(self.target) for v in f.components.values())
            cat_match = not self.categories or f.category in self.categories
            subj_match = self.target is not None and str(self.target) in f.subject
            if (comp_match or subj_match) or (self.target is None and cat_match) or (self.categories and cat_match):
                out.append(f)
        return out

    def timeline(self) -> Timeline:
        tl = self.incident.timeline
        if self.scope is Scope.EXECUTOR and self.target:
            return (
                tl.filter(lanes={f"executor:{self.target}"})
                if any(e.lane == f"executor:{self.target}" for e in tl.events)
                else tl.filter(component=("executor", str(self.target)))
            )
        if self.scope is Scope.STAGE and self.target:
            return tl.filter(component=("stage", str(self.target)))
        if self.scope is Scope.TASK and self.target:
            return tl.filter(component=("task", str(self.target)))
        if self.scope is Scope.STREAMING_QUERY:
            return tl.filter(lanes={"streaming"})
        return tl

    def evidence(self) -> list[Any]:
        ids = {e for f in self.findings() for e in f.evidence_ids}
        if self.target is not None:
            ids |= {e.id for e in self.incident.evidence if str(self.target) in e.components.values()}
        return [e for e in self.incident.evidence if e.id in ids]

    def summary(self, *, console: Any = None) -> str:
        from .reporting.console import print_report

        head = {
            "scope": self.scope.value,
            "target": self.target,
            "incident": self.incident.id,
            "status": self.incident.status.value,
            "findings": len(self.findings()),
            **{k: v for k, v in self.data.items() if not isinstance(v, list | dict)},
        }
        return print_report(head, console=console, title=f"{self.scope.value} investigation")

    def show_timeline(self, *, console: Any = None, limit: int = 60) -> str:
        from .reporting.console import print_timeline

        view = self.incident.model_copy(update={"timeline": self.timeline()})
        return print_timeline(view, console=console, limit=limit)

    def show_evidence(self, *, console: Any = None, limit: int = 50) -> str:
        from .reporting.console import print_evidence

        view = self.incident.model_copy(update={"evidence": self.evidence()})
        return print_evidence(view, console=console, limit=limit)

    def show_findings(self, *, console: Any = None) -> str:
        from .reporting.console import print_report

        return print_report(
            {f.rule_id: f"{f.severity.value} {f.confidence:.2f} {f.summary}" for f in self.findings()},
            console=console,
            title="Findings",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope.value,
            "target": self.target,
            "incident_id": self.incident.id,
            "data": self.data,
            "findings": [f.model_dump(mode="json") for f in self.findings()],
        }

    def export(self, path: PathLike) -> Path:
        return self.incident.export(path)


class _ScopedInvestigator:
    """Shared source handling for executor, stage and task investigations."""

    def __init__(
        self,
        source: Any = None,
        *,
        config: ForensicsConfig | None = None,
        event_log: PathLike | None = None,
        history_server: str | None = None,
        event_log_dir: PathLike | None = None,
    ) -> None:
        self.spark = source if source is not None and not isinstance(source, str | Path) else None
        self.event_log = event_log or (source if isinstance(source, str | Path) else None)
        self.config = config or ForensicsConfig()
        self.history_server = history_server
        self.event_log_dir = event_log_dir

    def _investigation(
        self, logs: Any, gc_logs: Any, platform: Any, application_id: str | None
    ) -> ForensicInvestigation:
        if self.event_log is not None:
            return _builder(
                self.config,
                None,
                event_log=self.event_log,
                app_id=application_id,
                logs=logs,
                gc_logs=gc_logs,
                platform=platform,
            )
        sf = SparkForensics(
            self.spark, config=self.config, history_server=self.history_server, event_log_dir=self.event_log_dir
        )
        inv = sf.builder(application_id)
        for p in _paths(logs):
            inv.add_log(p)
        for p in _paths(gc_logs):
            inv.add_gc_log(p)
        for p in _paths(platform):
            inv.add_platform_events(p)
        return inv


class ExecutorInvestigator(_ScopedInvestigator):
    def investigate(
        self,
        executor_id: str,
        *,
        logs: Any = None,
        gc_logs: Any = None,
        platform: Any = None,
        application_id: str | None = None,
    ) -> FocusedReport:
        inv = self._investigation(logs, gc_logs, platform, application_id)
        inc = inv.run(scope=Scope.EXECUTOR, target=str(executor_id))
        model = inv.inputs.model
        ex = model.executor(str(executor_id))
        if ex is None:
            raise EvidenceSourceError(f"executor {executor_id} does not appear in the evidence")
        view = analyze_executors(model, inv.inputs.platform.events).view(str(executor_id))
        failed = [t for t in model.task_failures if t.executor_id == str(executor_id) and t.status == "FAILED"]
        data = {
            "host": ex.host,
            "cores": ex.cores,
            "added_ms": ex.added_ms,
            "removed_ms": ex.removed_ms,
            "removed_reason": ex.removed_reason,
            "removal_kind": view.removal.kind if view and view.removal else None,
            "removal_expected": view.removal.expected if view and view.removal else None,
            "removal_basis": view.removal.basis if view and view.removal else None,
            "tasks_ended": ex.tasks_ended,
            "tasks_failed": ex.tasks_failed,
            "tasks_running_at_removal": ex.tasks_running_at_removal,
            "gc_ratio": view.gc_ratio if view else None,
            "peak_metrics": ex.peak_metrics,
            "failed_tasks": [
                {"task": t.task_id, "stage": f"{t.stage_id}.{t.stage_attempt}", "reason": t.reason} for t in failed[:50]
            ],
            "platform_events": [e.__dict__ for e in (view.platform_events if view else [])][:20],
            "exclusions": [x.model_dump() for x in ex.excluded],
        }
        return FocusedReport(
            inc, Scope.EXECUTOR, str(executor_id), data, (Category.EXECUTOR, Category.MEMORY, Category.INFRASTRUCTURE)
        )


class StageInvestigator(_ScopedInvestigator):
    def investigate(
        self,
        stage_id: str | int,
        *,
        logs: Any = None,
        gc_logs: Any = None,
        platform: Any = None,
        application_id: str | None = None,
    ) -> FocusedReport:
        inv = self._investigation(logs, gc_logs, platform, application_id)
        inc = inv.run(scope=Scope.STAGE, target=str(stage_id))
        atts = inv.inputs.model.stage_attempts(int(stage_id))
        if not atts:
            raise EvidenceSourceError(f"stage {stage_id} does not appear in the evidence")
        data = {
            "attempts": [
                {
                    "attempt": a.attempt,
                    "status": a.status,
                    "tasks": a.tasks_ended,
                    "failed": a.failed,
                    "duration_ms": a.duration_ms,
                    "failure_reason": (a.failure_reason or "")[:500],
                    "failed_partitions": len(a.failed_partitions),
                }
                for a in atts
            ],
            "name": atts[-1].name,
            "parents": atts[-1].parent_ids,
            "jobs": atts[-1].job_ids,
        }
        return FocusedReport(inc, Scope.STAGE, f"{stage_id}.{atts[-1].attempt}", data)


class TaskInvestigator(_ScopedInvestigator):
    def investigate(
        self,
        task_id: int,
        *,
        logs: Any = None,
        gc_logs: Any = None,
        platform: Any = None,
        application_id: str | None = None,
    ) -> FocusedReport:
        if self.event_log is None:
            raise EvidenceSourceError("task investigations need an event log (task-level detail)")
        inv = _builder(
            self.config,
            None,
            event_log=self.event_log,
            app_id=application_id,
            logs=logs,
            gc_logs=gc_logs,
            platform=platform,
            focus_task_ids={int(task_id)},
        )
        inc = inv.run(scope=Scope.TASK, target=str(task_id))
        t = next((x for x in inv.inputs.model.task_failures if x.task_id == int(task_id)), None)
        if t is None:
            raise EvidenceSourceError(f"task {task_id} does not appear in the event log")
        same = [a for a in inv.inputs.model.task_failures if a.stage_id == t.stage_id and a.index == t.index]
        data = {
            "task": t.model_dump(mode="json"),
            "attempts_of_partition": [
                {
                    "task": a.task_id,
                    "attempt": a.attempt,
                    "status": a.status,
                    "executor": a.executor_id,
                    "reason": a.reason,
                }
                for a in same
            ],
        }
        return FocusedReport(inc, Scope.TASK, str(task_id), data)


class MemoryForensics:
    def __init__(self, config: ForensicsConfig | None = None) -> None:
        self.config = config or ForensicsConfig()

    def analyze(
        self,
        *,
        event_log: PathLike | None = None,
        gc_log: PathLike | Iterable[PathLike] | None = None,
        logs: Any = None,
        platform: Any = None,
    ) -> FocusedReport:
        inv = _builder(self.config, None, event_log=event_log, logs=logs, gc_logs=gc_log, platform=platform)
        inc = inv.run(scope=Scope.APPLICATION)
        mem = analyze_memory(inv.inputs.model)
        data = {
            "memory": mem.to_dict(),
            "gc_logs": [analyze_gc_log(g).to_dict() for g in inv.inputs.gc_logs],
            "heap_timeline": mem.heap_timeline(),
            "total_disk_spill": mem.total_disk_spill,
        }
        return FocusedReport(
            inc, Scope.APPLICATION, None, data, (Category.MEMORY, Category.CONFIGURATION, Category.DATA_SKEW)
        )


@dataclass
class StreamingReport(FocusedReport):
    def show_bottlenecks(self, *, console: Any = None) -> str:
        from .reporting.console import print_report

        rows = {}
        for q in self.data.get("queries", []):
            rows[q["name"] or q["query_id"]] = (
                f"bottleneck={q['bottleneck']} behind={q['behind_fraction']} stalled={q['stalled']} "
                f"state_last={q['state_rows_last']} watermark_stuck={q['watermark_stuck_batches']}"
            )
        return print_report(rows or {"queries": "none"}, console=console, title="Streaming bottlenecks")

    def show_failure_hypotheses(self, *, console: Any = None) -> str:
        from .reporting.console import print_root_causes

        return print_root_causes(self.incident, console=console)


class StreamingInvestigator:
    def __init__(self, spark: Any = None, *, config: ForensicsConfig | None = None) -> None:
        self.spark = spark
        self.config = config or ForensicsConfig(mode=Mode.LIVE_READ_ONLY if spark is not None else Mode.OFFLINE)

    def investigate(
        self, query_id: str | None = None, *, progress: Any = None, event_log: PathLike | None = None, logs: Any = None
    ) -> StreamingReport:
        inv = _builder(self.config, None, event_log=event_log, logs=logs, streaming_progress=progress)
        if self.spark is not None and query_id is not None:
            q = LiveSparkSource(self.spark, redactor=inv.redactor).stream_query(query_id)
            if q is None:
                raise EvidenceSourceError(f"streaming query {query_id} is not active in this session")
            inv.inputs.model.streaming.append(q)
            inv.inputs.model.capabilities.append("streaming-progress")
            inv._record(
                f"live-stream:{query_id}", "collected", f"{len(q.progress)} progress record(s)", len(q.progress)
            )
        if not inv.inputs.model.streaming:
            raise EvidenceSourceError(
                "no streaming query evidence (pass progress=, event_log= or a live session with query_id=)"
            )
        inc = inv.run(scope=Scope.STREAMING_QUERY, target=query_id)
        qs = [
            analyze_query(q).to_dict() for q in inv.inputs.model.streaming if query_id is None or q.query_id == query_id
        ]
        return StreamingReport(inc, Scope.STREAMING_QUERY, query_id, {"queries": qs}, (Category.STREAMING,))


def severity_at_least(inc: Incident, level: Severity) -> bool:
    return inc.classification.severity.rank >= level.rank
