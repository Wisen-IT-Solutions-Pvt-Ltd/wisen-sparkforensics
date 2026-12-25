"""Stage failure analysis: initiating vs consequential failures, attempts, dependency impact."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from ..models.execution import ExecutionModel, StageAttempt

_MAX_FAILED = re.compile(r"Task (?P<task>\S+) in stage (?P<stage>[\d.]+) failed (?P<n>\d+) times")
_MAX_CONSECUTIVE = re.compile(r"has failed the maximum allowable number of times: (?P<n>\d+)")
_CANCELLED = re.compile(r"cancel|SparkContext was shut down|killed via the Web UI|part of cancelled job group", re.I)
_FETCH = re.compile(r"FetchFailed|MetadataFetchFailed|Missing an output location for shuffle", re.I)


@dataclass
class StageFailure:
    stage: StageAttempt
    kind: str  # task-failures-exceeded, max-consecutive-attempts, fetch-failure, cancelled, dependency, other
    initiating: bool
    max_task_failures: int | None = None
    explanation: str = ""
    upstream: list[int] = field(default_factory=list)
    downstream_affected: list[int] = field(default_factory=list)


@dataclass
class StageAnalysis:
    graph: Any  # networkx.DiGraph of stage ids (parent -> child)
    failures: list[StageFailure]
    retried: dict[int, list[StageAttempt]]
    initiating: StageFailure | None

    def failure_for(self, stage_id: int) -> list[StageFailure]:
        return [f for f in self.failures if f.stage.stage_id == stage_id]

    def to_dict(self) -> dict[str, Any]:
        return {
            "failed_stages": [
                {
                    "stage": f.stage.key,
                    "kind": f.kind,
                    "initiating": f.initiating,
                    "explanation": f.explanation,
                    "downstream_affected": f.downstream_affected[:50],
                }
                for f in self.failures
            ],
            "retried_stages": {str(k): len(v) for k, v in self.retried.items()},
            "initiating": self.initiating.stage.key if self.initiating else None,
        }


def stage_graph(model: ExecutionModel, max_nodes: int = 50000) -> Any:
    g = nx.DiGraph()
    for st in model.stages[:max_nodes]:
        g.add_node(st.stage_id, name=st.name, status=st.status)
        for p in st.parent_ids:
            g.add_edge(p, st.stage_id)
    return g


def classify_stage_failure(st: StageAttempt) -> tuple[str, int | None]:
    reason = st.failure_reason or ""
    m = _MAX_FAILED.search(reason)
    if m:
        return "task-failures-exceeded", int(m.group("n"))
    if _MAX_CONSECUTIVE.search(reason):
        return "max-consecutive-attempts", None
    if _CANCELLED.search(reason):
        return "cancelled", None
    if _FETCH.search(reason) or st.failure_reasons.get("FetchFailed"):
        return "fetch-failure", None
    if "because some of its tasks had failed" in reason or "dependency" in reason.lower():
        return "dependency", None
    return "other", None


def analyze_stages(model: ExecutionModel) -> StageAnalysis:
    g = stage_graph(model)
    failures: list[StageFailure] = []
    for st in sorted(model.failed_stages, key=lambda s: (s.completion_ms or 0, s.stage_id)):
        kind, n = classify_stage_failure(st)
        upstream = list(g.predecessors(st.stage_id)) if st.stage_id in g else []
        downstream = sorted(nx.descendants(g, st.stage_id)) if st.stage_id in g else []
        affected = [
            d for d in downstream if (s := model.stage(d)) is not None and s.status in ("FAILED", "SKIPPED", "PENDING")
        ]
        failures.append(StageFailure(st, kind, False, n, upstream=upstream, downstream_affected=affected))
    # initiating: earliest failure that is not a cancellation or fetch failure explained by an earlier event
    lost_times = sorted(e.removed_ms for e in model.removed_executors if e.removed_ms is not None)
    initiating = None
    for f in failures:
        if f.kind == "cancelled":
            f.explanation = "cancelled as a consequence of another failure or a user action"
            continue
        if f.kind == "fetch-failure" and any(t <= (f.stage.completion_ms or 0) for t in lost_times):
            f.explanation = "shuffle input lost after an executor was removed earlier"
            continue
        if initiating is None:
            f.initiating = True
            initiating = f
            f.explanation = "earliest failure not explained by an earlier failure in the event log"
        else:
            f.explanation = f"failed after stage {initiating.stage.key}"
    retried = {sid: model.stage_attempts(sid) for sid in {s.stage_id for s in model.stages if s.attempt > 0}}
    return StageAnalysis(graph=g, failures=failures, retried=retried, initiating=initiating)
