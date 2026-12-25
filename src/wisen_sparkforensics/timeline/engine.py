"""Timeline reconstruction from the execution model and other evidence.

Only recorded events become timeline entries. Event-log timestamps share the driver's clock;
events from executor/host logs and platforms keep their own clock name and are shifted only by
an *estimated* offset when one is available (see :mod:`..correlation.engine`). Events with no
timestamp keep their source order (``order``) and are marked ``absent`` instead of being given
an invented time.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import networkx as nx

from ..models.common import Severity, TimestampQuality
from ..models.evidence import Evidence
from ..models.execution import ExecutionModel
from ..models.timeline import CriticalPathStep, Timeline, TimelineEvent, TimelineGap
from ..utils.ids import short_hash
from ..utils.units import fmt_time

_SEV_BY_CATEGORY = {
    "task-failed": Severity.MEDIUM,
    "task-killed": Severity.LOW,
    "stage-failed": Severity.HIGH,
    "job-failed": Severity.HIGH,
    "executor-removed": Severity.HIGH,
    "sql-failed": Severity.HIGH,
    "streaming-terminated": Severity.CRITICAL,
    "unschedulable": Severity.HIGH,
}


def job_gaps(model: ExecutionModel, min_gap_ms: float) -> list[TimelineGap]:
    """Intervals inside the application with no running job."""
    spans = sorted(
        (j.submission_ms, j.completion_ms or j.submission_ms) for j in model.jobs if j.submission_ms is not None
    )
    out: list[TimelineGap] = []
    start = model.app.start_ms
    end = model.app.end_ms or model.diagnostics.last_event_ms
    cursor = start
    for s, e in spans:
        if cursor is not None and s is not None and s - cursor >= min_gap_ms:
            out.append(TimelineGap(start_ms=int(cursor), end_ms=int(s), lane="jobs", description="no job running"))
        cursor = max(cursor or 0, e or 0)
    if cursor is not None and end is not None and end - cursor >= min_gap_ms and spans:
        out.append(
            TimelineGap(start_ms=int(cursor), end_ms=int(end), lane="jobs", description="no job running before the end")
        )
    return out


def critical_path(model: ExecutionModel, max_nodes: int = 20000) -> list[CriticalPathStep]:
    """Longest duration-weighted path through the stage DAG (stages that actually ran)."""
    g = nx.DiGraph()
    ran = {s.stage_id: s for s in model.stages if s.status in ("COMPLETE", "FAILED") and s.duration_ms is not None}
    for sid, st in list(ran.items())[:max_nodes]:
        g.add_node(sid, w=st.duration_ms or 0.0)
        for p in st.parent_ids:
            if p in ran:
                g.add_edge(p, sid)
    if not g.nodes or not nx.is_directed_acyclic_graph(g):
        return []
    best: dict[int, tuple[float, list[int]]] = {}
    for n in nx.topological_sort(g):
        preds = [best[p] for p in g.predecessors(n) if p in best]
        base = max(preds, key=lambda x: x[0]) if preds else (0.0, [])
        best[n] = (base[0] + float(g.nodes[n]["w"]), [*base[1], n])
    _, path = max(best.values(), key=lambda x: x[0])
    steps = []
    for sid in path:
        st = ran[sid]
        steps.append(
            CriticalPathStep(
                node=f"stage {sid}",
                label=st.name[:80],
                start_ms=st.submission_ms,
                end_ms=st.completion_ms,
                duration_ms=st.duration_ms,
            )
        )
    return steps


class TimelineBuilder:
    def __init__(self, *, max_events: int = 20000, clock_offsets_ms: dict[str, float] | None = None) -> None:
        self.max_events = max_events
        self.offsets = clock_offsets_ms or {}
        self.events: list[TimelineEvent] = []
        self.dropped = 0
        self._order = 0

    def add(self, ev: TimelineEvent) -> None:
        self._order += 1
        ev.order = self._order
        if len(self.events) >= self.max_events:
            self.dropped += 1
            return
        self.events.append(ev)

    def from_model(self, model: ExecutionModel, keys: dict[str, str] | None = None) -> TimelineBuilder:
        k = keys or {}
        app = model.app
        if app.start_ms is not None:
            self.add(
                TimelineEvent(
                    id="app-start",
                    time_ms=app.start_ms,
                    end_ms=app.end_ms,
                    kind="application-start",
                    label=f"Application {app.app_name or app.app_id} started",
                    evidence_ids=[e for e in [k.get("app")] if e],
                )
            )
        for ex in model.executors:
            lane = f"executor:{ex.executor_id}"
            if ex.added_ms is not None and not ex.is_driver:
                self.add(
                    TimelineEvent(
                        id=f"exec-add-{ex.executor_id}",
                        time_ms=ex.added_ms,
                        end_ms=ex.removed_ms,
                        kind="executor-added",
                        lane=lane,
                        label=f"Executor {ex.executor_id} added on {ex.host or '?'}",
                        components={"executor": ex.executor_id},
                    )
                )
            if ex.removed_ms is not None:
                self.add(
                    TimelineEvent(
                        id=f"exec-rm-{ex.executor_id}",
                        time_ms=ex.removed_ms,
                        kind="executor-removed",
                        lane=lane,
                        label=f"Executor {ex.executor_id} removed: {(ex.removed_reason or '')[:120]}",
                        severity=Severity.HIGH,
                        components={"executor": ex.executor_id},
                        evidence_ids=[e for e in [k.get(f"executor:{ex.executor_id}")] if e],
                    )
                )
            for i, x in enumerate(ex.excluded):
                self.add(
                    TimelineEvent(
                        id=f"exec-excl-{ex.executor_id}-{i}",
                        time_ms=x.time_ms,
                        kind="executor-excluded",
                        lane=lane,
                        label=f"Executor {ex.executor_id} {'un-' if x.lifted else ''}excluded",
                        severity=Severity.MEDIUM,
                        quality=TimestampQuality.OBSERVED if x.time_ms else TimestampQuality.ABSENT,
                    )
                )
        for j in model.jobs:
            if j.submission_ms is None:
                continue
            self.add(
                TimelineEvent(
                    id=f"job-{j.job_id}",
                    time_ms=j.submission_ms,
                    end_ms=j.completion_ms,
                    kind="job",
                    lane="jobs",
                    label=f"Job {j.job_id} {j.result.lower()}: {j.description[:80]}",
                    severity=Severity.HIGH if j.result == "FAILED" else Severity.INFO,
                    components={"job": str(j.job_id)},
                    evidence_ids=[e for e in [k.get(f"job:{j.job_id}")] if e],
                )
            )
        for st in model.stages:
            if st.submission_ms is None:
                continue
            failed = st.status == "FAILED"
            self.add(
                TimelineEvent(
                    id=f"stage-{st.key}",
                    time_ms=st.submission_ms,
                    end_ms=st.completion_ms,
                    kind="stage",
                    lane="stages",
                    label=f"Stage {st.key} {st.status.lower()} ({st.tasks_ended} tasks, {st.failed} failed): {st.name[:60]}",
                    severity=Severity.HIGH if failed else (Severity.MEDIUM if st.failed else Severity.INFO),
                    components={"stage": st.key},
                    evidence_ids=[e for e in [k.get(f"stage:{st.key}")] if e],
                    attributes={"parents": st.parent_ids, "jobs": st.job_ids},
                )
            )
        for t in model.task_failures:
            if t.status not in ("FAILED", "KILLED"):
                continue
            self.add(
                TimelineEvent(
                    id=f"task-{t.task_id}",
                    time_ms=t.finish_ms,
                    kind="task-failed" if t.status == "FAILED" else "task-killed",
                    lane=f"executor:{t.executor_id}",
                    label=f"Task {t.task_id} ({t.stage_id}.{t.stage_attempt} p{t.index}#{t.attempt}) "
                    f"{t.reason}: {(t.description or '')[:100]}",
                    severity=Severity.MEDIUM if t.status == "FAILED" else Severity.LOW,
                    quality=TimestampQuality.OBSERVED if t.finish_ms else TimestampQuality.ABSENT,
                    components={
                        "task": str(t.task_id),
                        "stage": f"{t.stage_id}.{t.stage_attempt}",
                        "executor": t.executor_id or "",
                    },
                    evidence_ids=[e for e in [k.get(f"task:{t.task_id}")] if e],
                )
            )
        for q in model.sql:
            if q.start_ms is None:
                continue
            self.add(
                TimelineEvent(
                    id=f"sql-{q.execution_id}",
                    time_ms=q.start_ms,
                    end_ms=q.end_ms,
                    kind="sql",
                    lane="sql",
                    label=f"SQL {q.execution_id}{' FAILED' if q.failed else ''}: {q.description[:80]}",
                    severity=Severity.HIGH if q.failed else Severity.INFO,
                    components={"sql": str(q.execution_id)},
                )
            )
        for sq in model.streaming:
            for p in sq.progress[-500:]:
                self.add(
                    TimelineEvent(
                        id=f"batch-{sq.query_id}-{p.batch_id}",
                        time_ms=p.timestamp_ms,
                        kind="micro-batch",
                        lane=f"streaming:{sq.name or sq.query_id[:8]}",
                        label=f"Batch {p.batch_id}: {p.num_input_rows or 0:.0f} rows, "
                        f"{p.durations.get('triggerExecution', 0):.0f} ms",
                        end_ms=int(p.timestamp_ms + p.durations.get("triggerExecution", 0)) if p.timestamp_ms else None,
                        quality=TimestampQuality.OBSERVED if p.timestamp_ms else TimestampQuality.ABSENT,
                    )
                )
            if sq.terminated_ms or sq.exception:
                self.add(
                    TimelineEvent(
                        id=f"stream-end-{sq.query_id}",
                        time_ms=sq.terminated_ms,
                        kind="streaming-terminated",
                        lane=f"streaming:{sq.name or sq.query_id[:8]}",
                        label=f"Query {sq.name or sq.query_id} terminated"
                        + (": " + sq.exception.splitlines()[0][:100] if sq.exception else ""),
                        severity=Severity.CRITICAL if sq.exception else Severity.INFO,
                        quality=TimestampQuality.OBSERVED if sq.terminated_ms else TimestampQuality.INFERRED,
                    )
                )
        if app.end_ms is not None:
            self.add(TimelineEvent(id="app-end", time_ms=app.end_ms, kind="application-end", label="Application ended"))
        return self

    def from_evidence(self, records: Iterable[Evidence], *, skip_sources: set[str] | None = None) -> TimelineBuilder:
        """Adds non-event-log evidence (logs, GC, platform) on its own clock, corrected by known offsets."""
        skip = skip_sources or {"event-log", "derived"}
        for ev in records:
            if ev.source_type.value in skip:
                continue
            t = ev.event_time_ms
            quality = ev.time_quality
            if t is not None and ev.clock in self.offsets:
                t = int(t - self.offsets[ev.clock])
                quality = TimestampQuality.INFERRED
            lane = (
                "platform"
                if ev.clock == "platform"
                else ("gc" if ev.source_type.value == "gc-log" else f"log:{ev.clock}")
            )
            self.add(
                TimelineEvent(
                    id=f"ev-{ev.id}",
                    time_ms=t,
                    kind=ev.category,
                    lane=lane,
                    label=ev.summary[:160],
                    severity=_SEV_BY_CATEGORY.get(
                        ev.category, Severity.MEDIUM if "error" in ev.summary.lower() else Severity.INFO
                    ),
                    quality=quality,
                    clock=ev.clock,
                    components=ev.components,
                    evidence_ids=[ev.id],
                )
            )
        return self

    def build(self, model: ExecutionModel | None = None, *, gap_ms: float = 300_000) -> Timeline:
        evs = sorted(self.events, key=lambda e: (e.time_ms is None, e.time_ms or 0, e.order))
        tl = Timeline(events=evs, clock_offsets_ms=dict(self.offsets), dropped_events=self.dropped)
        if model is not None:
            tl.gaps = job_gaps(model, gap_ms)
            tl.critical_path = critical_path(model)
        if self.dropped:
            tl.notes.append(f"{self.dropped} event(s) beyond limits.max_timeline_events were not added")
        if any(e.quality is TimestampQuality.INFERRED for e in evs):
            tl.notes.append("events marked 'inferred' were shifted by an estimated clock offset")
        if any(e.time_ms is None for e in evs):
            tl.notes.append("events without a timestamp are listed in source order at the end")
        return tl


def build_timeline(
    model: ExecutionModel,
    evidence: Iterable[Evidence] = (),
    *,
    keys: dict[str, str] | None = None,
    clock_offsets_ms: dict[str, float] | None = None,
    max_events: int = 20000,
) -> Timeline:
    b = TimelineBuilder(max_events=max_events, clock_offsets_ms=clock_offsets_ms)
    b.from_model(model, keys)
    b.from_evidence(evidence)
    return b.build(model)


def failure_propagation_graph(model: ExecutionModel) -> Any:
    """Graph of failure propagation: executor loss -> task failures -> stage failure -> job failure."""
    g = nx.DiGraph()
    for ex in model.removed_executors:
        g.add_node(f"executor:{ex.executor_id}", kind="executor-removed", time=ex.removed_ms)
    for t in model.task_failures:
        if t.status != "FAILED":
            continue
        tn = f"task:{t.task_id}"
        g.add_node(tn, kind="task-failed", reason=t.reason, time=t.finish_ms)
        if t.reason == "ExecutorLostFailure" and f"executor:{t.executor_id}" in g:
            g.add_edge(f"executor:{t.executor_id}", tn, relation="lost-with")
        if t.reason == "FetchFailed" and t.fetch_failed and f"executor:{t.fetch_failed.get('executor_id')}" in g:
            g.add_edge(f"executor:{t.fetch_failed.get('executor_id')}", tn, relation="shuffle-source-lost")
        sn = f"stage:{t.stage_id}.{t.stage_attempt}"
        g.add_node(sn, kind="stage")
        g.add_edge(tn, sn, relation="failed-in")
    for st in model.failed_stages:
        sn = f"stage:{st.key}"
        g.add_node(sn, kind="stage-failed", time=st.completion_ms)
        for jid in st.job_ids:
            j = model.job(jid)
            if j is not None and j.result == "FAILED":
                g.add_node(f"job:{jid}", kind="job-failed", time=j.completion_ms)
                g.add_edge(sn, f"job:{jid}", relation="aborted")
    return g


def compare_timelines(a: Timeline, b: Timeline) -> dict[str, Any]:
    """Counts by kind and duration difference between two timelines."""

    def summary(t: Timeline) -> dict[str, Any]:
        kinds: dict[str, int] = {}
        for e in t.events:
            kinds[e.kind] = kinds.get(e.kind, 0) + 1
        return {
            "kinds": kinds,
            "start": t.start_ms,
            "end": t.end_ms,
            "duration_ms": (t.end_ms - t.start_ms) if t.start_ms is not None and t.end_ms is not None else None,
            "failures": sum(1 for e in t.events if e.is_failure),
        }

    sa, sb = summary(a), summary(b)
    return {
        "baseline": sa,
        "candidate": sb,
        "kind_differences": {
            k: sb["kinds"].get(k, 0) - sa["kinds"].get(k, 0)
            for k in sorted(set(sa["kinds"]) | set(sb["kinds"]))
            if sb["kinds"].get(k, 0) != sa["kinds"].get(k, 0)
        },
    }


def export_timeline(tl: Timeline, path: str | Path, *, format: str | None = None) -> Path:
    out = Path(path)
    fmt = (format or out.suffix.lstrip(".") or "json").lower()
    if fmt == "json":
        out.write_text(tl.model_dump_json(indent=2), encoding="utf-8")
    elif fmt == "csv":
        with out.open("w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(
                ["time", "time_ms", "end_ms", "quality", "clock", "lane", "kind", "severity", "label", "evidence"]
            )
            for e in tl.events:
                from ..evidence.store import _csv_safe

                label = _csv_safe(e.label)
                w.writerow(
                    [
                        fmt_time(e.time_ms) if e.time_ms else "",
                        e.time_ms,
                        e.end_ms,
                        e.quality.value,
                        e.clock,
                        e.lane,
                        e.kind,
                        e.severity.value,
                        label,
                        ";".join(e.evidence_ids),
                    ]
                )
    elif fmt == "html":
        from ..reporting.html import render_timeline_html

        out.write_text(render_timeline_html(tl), encoding="utf-8")
    else:
        raise ValueError(f"unsupported timeline format {fmt!r} (json, csv, html)")
    return out


def timeline_id(*parts: object) -> str:
    return "TL-" + short_hash(*parts)


def to_vis_items(tl: Timeline, limit: int = 5000) -> list[dict[str, Any]]:
    """Items for the dashboard's timeline view (JSON-safe)."""
    return [json.loads(e.model_dump_json()) for e in tl.events[:limit]]
