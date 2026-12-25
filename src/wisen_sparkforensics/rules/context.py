"""What a rule sees: the inputs, lazily computed analyses, evidence helpers and finding factory."""

from __future__ import annotations

from collections.abc import Iterable
from functools import cached_property
from typing import Any

from ..analyzers.dependencies import DependencyAnalysis, analyze_dependencies
from ..analyzers.executor import ExecutorAnalysis, analyze_executors
from ..analyzers.gc import EventLogGC, GCAnalysis, analyze_gc_log, gc_from_model
from ..analyzers.memory import MemoryAnalysis, analyze_memory
from ..analyzers.shuffle import ShuffleAnalysis, analyze_shuffle
from ..analyzers.skew import SkewAnalysis, analyze_skew
from ..analyzers.sql import SQLAnalysis, analyze_sql
from ..analyzers.stage import StageAnalysis, analyze_stages
from ..analyzers.streaming import StreamingQueryAnalysis, analyze_streaming
from ..analyzers.task import TaskAnalysis, analyze_tasks
from ..config import ForensicsConfig
from ..core.inputs import InvestigationInputs
from ..evidence.store import EvidenceStore
from ..exception_intelligence.analyzer import ExceptionGroup, ExceptionIndex, ExceptionOccurrence
from ..models.common import FindingRole, Reliability, Severity, SourceType, TimestampQuality
from ..models.execution import ExecutionModel
from ..models.findings import Finding
from ..sources.gclog import GCEvent, GCLog
from ..sources.logs import LogRecord, LogSource
from ..sources.platform import PlatformEvent
from ..utils.ids import short_hash
from .base import Rule, RuleSpec


class RuleContext:
    def __init__(
        self,
        inputs: InvestigationInputs,
        store: EvidenceStore,
        config: ForensicsConfig | None = None,
        params: dict[str, dict[str, Any]] | None = None,
        extra_kinds: Any = (),
    ) -> None:
        self.inputs = inputs
        self.extra_kinds = tuple(extra_kinds)
        self.store = store
        self.config = config or ForensicsConfig()
        self._params = params or {}
        self.current: Rule | None = None
        self.available = inputs.available()

    # ------------------------------------------------------------------ basics
    @property
    def model(self) -> ExecutionModel:
        return self.inputs.model

    @property
    def logs(self) -> list[LogSource]:
        return self.inputs.logs

    @property
    def platform_events(self) -> list[PlatformEvent]:
        return self.inputs.platform.events

    def has(self, *inputs: str) -> bool:
        return all(i in self.available for i in inputs)

    def conf(self, key: str, default: str | None = None) -> str | None:
        return self.model.conf(key, default)

    def conf_bool(self, key: str, default: bool) -> bool:
        v = self.conf(key)
        return default if v is None else v.strip().lower() == "true"

    @property
    def spec(self) -> RuleSpec:
        assert self.current is not None, "param() and finding() are only valid inside a rule"
        return self.current.spec

    def param(self, name: str) -> Any:
        overrides = self._params.get(self.spec.id, {})
        if name in overrides:
            return overrides[name]
        if name not in self.spec.params:
            raise KeyError(f"rule {self.spec.id} has no parameter {name!r}")
        return self.spec.params[name]

    @property
    def skew_ms(self) -> int:
        return self.config.clock_skew_tolerance_ms

    @property
    def failure_observed(self) -> bool:
        m = self.model
        return bool(
            m.failed_jobs
            or m.failed_stages
            or any(t.status == "FAILED" for t in m.task_failures)
            or any(q.exception for q in m.streaming)
            or self.inputs.user_exceptions
        )

    # ------------------------------------------------------------------ analyses (computed once)
    @cached_property
    def exceptions(self) -> ExceptionIndex:
        idx = ExceptionIndex(extra_kinds=self.extra_kinds)
        idx.add_model(self.model, self.store.keys)
        for src in self.logs:
            for rec in src.records:
                if rec.stack and ("Exception" in rec.stack or "Error" in rec.stack or "Traceback" in rec.stack):
                    eid = self.log_evidence(rec)
                    exid = rec.role.split(":", 1)[1] if rec.role.startswith("executor:") else None
                    idx.add_text(
                        rec.text,
                        ExceptionOccurrence(
                            f"log:{src.name}",
                            "driver" if rec.role == "driver" else "executor",
                            rec.time_ms,
                            executor_id=exid,
                            evidence_id=eid,
                        ),
                    )
        for ue in self.inputs.user_exceptions:
            eid = self.store.record(
                SourceType.STACK_TRACE,
                ue.source,
                "exception",
                ue.text.split("\n", 1)[0][:300],
                key=short_hash(ue.text),
                time_ms=ue.time_ms,
                reliability=Reliability.MEDIUM,
                attributes={"text": ue.text[:20000]},
            )
            idx.add_text(ue.text, ExceptionOccurrence("user", ue.scope, ue.time_ms, evidence_id=eid))
        return idx

    @cached_property
    def executors(self) -> ExecutorAnalysis:
        return analyze_executors(self.model, self.platform_events, skew_tolerance_ms=self.skew_ms)

    @cached_property
    def memory(self) -> MemoryAnalysis:
        return analyze_memory(self.model)

    @cached_property
    def stages(self) -> StageAnalysis:
        return analyze_stages(self.model)

    @cached_property
    def tasks(self) -> TaskAnalysis:
        return analyze_tasks(self.model)

    @cached_property
    def shuffle(self) -> ShuffleAnalysis:
        return analyze_shuffle(self.model, skew_tolerance_ms=self.skew_ms)

    @cached_property
    def skew(self) -> SkewAnalysis:
        return analyze_skew(self.model)

    @cached_property
    def streaming(self) -> list[StreamingQueryAnalysis]:
        return analyze_streaming(self.model.streaming)

    @cached_property
    def sql(self) -> SQLAnalysis:
        return analyze_sql(self.model)

    @cached_property
    def dependencies(self) -> DependencyAnalysis:
        return analyze_dependencies(self.model)

    @cached_property
    def gc(self) -> list[GCAnalysis]:
        return [analyze_gc_log(g) for g in self.inputs.gc_logs]

    @cached_property
    def eventlog_gc(self) -> EventLogGC:
        return gc_from_model(self.model)

    # ------------------------------------------------------------------ evidence helpers
    def ev(self, key: str) -> str | None:
        return self.store.by_key(key)

    def evs(self, keys: Iterable[str]) -> list[str]:
        return [e for e in (self.store.by_key(k) for k in keys) if e]

    def group_evidence(self, group: ExceptionGroup, limit: int = 8) -> list[str]:
        out = []
        for occ in group.occurrences:
            if occ.evidence_id and occ.evidence_id not in out:
                out.append(occ.evidence_id)
            if len(out) >= limit:
                break
        return out

    def groups_with(self, *kinds: str, sources: set[str] | None = None) -> list[ExceptionGroup]:
        gs = self.exceptions.with_kind(*kinds)
        if sources is not None:
            gs = [
                g
                for g in gs
                if any(
                    src in g.sources or (src == "log" and any(s.startswith("log:") for s in g.sources))
                    for src in sources
                )
            ]
        return gs

    def log_evidence(self, rec: LogRecord) -> str | None:
        st = (
            SourceType.DRIVER_LOG
            if rec.role == "driver"
            else (
                SourceType.EXECUTOR_LOG
                if rec.role.startswith(("executor", "container"))
                else SourceType.APPLICATION_LOG
            )
        )
        comps = {"executor": rec.role.split(":", 1)[1]} if rec.role.startswith("executor:") else {}
        return self.store.record(
            st,
            f"{rec.source}:{rec.line}",
            "log-record",
            f"[{rec.level}] {rec.logger}: {rec.message[:400]}",
            key=f"{rec.source}:{rec.line}",
            time_ms=rec.time_ms,
            clock=rec.clock,
            components=comps,
            attributes={"signals": rec.signals, "stack": rec.stack[:4000] if rec.stack else None},
            reliability=Reliability.MEDIUM,
        )

    def log_records(self, signal: str, roles: set[str] | None = None) -> list[LogRecord]:
        out = []
        for src in self.logs:
            for rec in src.records:
                if signal in rec.signals and (roles is None or rec.role in roles or rec.role.split(":")[0] in roles):
                    out.append(rec)
        return out

    def platform_evidence(self, e: PlatformEvent) -> str | None:
        return self.store.record(
            SourceType.KUBERNETES
            if e.platform == "kubernetes"
            else (SourceType.YARN if e.platform == "yarn" else SourceType.CLOUD),
            f"{e.platform}:{e.target}",
            f"platform-{e.kind}",
            f"{e.platform} {e.reason or e.kind} on {e.target or e.host or 'unknown'}: {e.message[:300]}",
            key=f"{e.platform}:{e.target}:{e.reason}:{e.time_ms}:{e.exit_code}",
            time_ms=e.time_ms,
            clock="platform",
            components={"executor": e.executor_id, "host": e.host},
            attributes={"kind": e.kind, "exit_code": e.exit_code, "count": e.count, **e.attributes},
            reliability=Reliability.HIGH,
        )

    def gc_evidence(self, log: GCLog, event: GCEvent | None = None, summary: str | None = None) -> str | None:
        key = f"{log.name}:{event.gc_id if event else 'summary'}:{event.uptime_s if event else ''}"
        return self.store.record(
            SourceType.GC_LOG,
            log.name,
            "gc-event" if event else "gc-summary",
            summary
            or (f"{event.kind} GC pause {event.pause_ms:.0f} ms ({event.cause})" if event else f"GC log {log.name}"),
            key=key,
            time_ms=event.time_ms if event else log.first_ms,
            time_quality=TimestampQuality.OBSERVED if (event and event.time_ms) else TimestampQuality.ABSENT,
            clock=f"host:{self.inputs.gc_log_roles.get(log.name, 'unknown')}",
            components={"executor": self.inputs.gc_log_roles.get(log.name, "").split(":", 1)[-1] or None},
            attributes={
                "pause_ms": event.pause_ms if event else None,
                "kind": event.kind if event else None,
                "uptime_s": event.uptime_s if event else None,
                "occupancy_after": event.occupancy_after if event else None,
                "collector": log.collector,
            },
            reliability=Reliability.HIGH,
        )

    def derive(
        self,
        summary: str,
        *,
        key: str,
        derived_from: Iterable[str | None],
        category: str = "analysis",
        time_ms: int | None = None,
        components: dict[str, Any] | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> str | None:
        rid = self.current.id if self.current else "ctx"
        return self.store.derive(
            category,
            summary,
            derived_from=derived_from,
            key=f"{rid}:{key}",
            time_ms=time_ms,
            components=components,
            attributes=attributes,
        )

    # ------------------------------------------------------------------ findings
    def finding(
        self,
        subject: str,
        summary: str,
        *,
        evidence: Iterable[str | None] = (),
        contradicting: Iterable[str | None] = (),
        confidence: float | None = None,
        severity: Severity | None = None,
        hypothesis: str | None = None,
        role: FindingRole | None = None,
        confirming: bool = False,
        time_ms: int | None = None,
        components: dict[str, Any] | None = None,
        attributes: dict[str, Any] | None = None,
        title: str | None = None,
    ) -> Finding:
        spec = self.spec
        ev_ids = list(dict.fromkeys(e for e in evidence if e))
        contra = list(dict.fromkeys(e for e in contradicting if e))
        if time_ms is None:
            times = [t for t in (self.store.get(e).event_time_ms for e in ev_ids if self.store.get(e)) if t is not None]  # type: ignore[union-attr]
            time_ms = min(times) if times else None
        conf = spec.confidence if confidence is None else confidence
        attrs = dict(attributes or {})
        if spec.contradicts:
            attrs.setdefault("contradicts", list(spec.contradicts))
        return Finding(
            id=f"FND-{spec.id}-{short_hash(subject, summary[:80])}",
            rule_id=spec.id,
            rule_version=spec.version,
            title=title or spec.name,
            category=spec.category,
            severity=severity or spec.severity,
            confidence=round(max(0.0, min(1.0, conf)), 3),
            role=role or spec.role,
            hypothesis=hypothesis or spec.hypothesis,
            summary=summary,
            subject=subject,
            components={str(k): str(v) for k, v in (components or {}).items() if v is not None},
            evidence_ids=ev_ids,
            contradicting_evidence_ids=contra,
            confirming=confirming,
            time_ms=time_ms,
            attributes=attrs,
            remediation=spec.remediation,
            verification=spec.verification,
        )
