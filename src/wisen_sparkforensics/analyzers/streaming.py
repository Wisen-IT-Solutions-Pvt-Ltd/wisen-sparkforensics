"""Structured Streaming forensics from progress events.

Source lag in records is reported only when the source exposes it (Kafka source metrics
``avgOffsetsBehindLatest`` / ``maxOffsetsBehindLatest`` since Spark 3.2, or comparable custom
metrics). Otherwise only rate imbalance is reported, which is evidence of falling behind, not
a measured lag. Checkpoints are never read or modified by this module.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import StreamingProgress, StreamingQuery
from ..utils.stats import is_monotonic_increasing, linear_slope, median

_LAG_KEYS = ("maxOffsetsBehindLatest", "avgOffsetsBehindLatest", "minOffsetsBehindLatest")


@dataclass
class StreamingQueryAnalysis:
    query: StreamingQuery
    batches: int
    behind_batches: int  # batches where input rate exceeded processing rate
    behind_fraction: float | None
    mean_input_rps: float | None
    mean_processed_rps: float | None
    trigger_median_ms: float | None
    trigger_last_ms: float | None
    trigger_slope_ms: float | None  # ms per batch
    interval_median_ms: float | None
    max_gap_ms: float | None
    stalled: bool
    state_rows: list[float] = field(default_factory=list)
    state_growth_monotonic: bool = False
    state_slope: float | None = None
    watermark_stuck_batches: int = 0
    rows_dropped_by_watermark: float = 0.0
    measured_lag: dict[str, float] = field(default_factory=dict)
    duration_shares: dict[str, float] = field(default_factory=dict)  # share of triggerExecution per phase
    bottleneck: str | None = None  # source, sink, processing, planning, commit
    restarts: int = 0

    def to_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if k not in ("query", "state_rows")}
        d["query_id"] = self.query.query_id
        d["name"] = self.query.name
        d["exception"] = (self.query.exception or "")[:500] or None
        d["state_rows_last"] = self.state_rows[-1] if self.state_rows else None
        return d


def analyze_query(q: StreamingQuery, *, stall_factor: float = 5.0, min_batches: int = 5) -> StreamingQueryAnalysis:
    prog: list[StreamingProgress] = sorted(q.progress, key=lambda p: (p.timestamp_ms or 0, p.batch_id))
    with_input = [p for p in prog if (p.num_input_rows or 0) > 0]
    behind = [
        p
        for p in with_input
        if p.input_rows_per_second is not None
        and p.processed_rows_per_second is not None
        and p.input_rows_per_second > p.processed_rows_per_second * 1.05
    ]
    trig = [p.durations.get("triggerExecution") for p in prog if p.durations.get("triggerExecution") is not None]
    trig_f = [float(t) for t in trig if t is not None]
    ts = [p.timestamp_ms for p in prog if p.timestamp_ms is not None]
    intervals = [float(b - a) for a, b in itertools.pairwise(ts) if b >= a]
    interval_med = median(intervals) if intervals else None
    max_gap = max(intervals) if intervals else None
    stalled = bool(
        interval_med and max_gap and len(intervals) >= min_batches and max_gap >= stall_factor * max(interval_med, 1.0)
    )
    state = [p.state_rows for p in prog if p.state_rows is not None]
    state_f = [float(s) for s in state if s is not None]
    stuck = 0
    run = 0
    last_wm = None
    for p in prog:
        if p.watermark is None:
            continue
        if p.watermark == last_wm and (p.num_input_rows or 0) > 0:
            run += 1
            stuck = max(stuck, run)
        else:
            run = 0
        last_wm = p.watermark
    lag: dict[str, float] = {}
    if prog:
        for src in prog[-1].sources:
            for k in _LAG_KEYS:
                v = src.metrics.get(k)
                try:
                    if v is not None:
                        lag[f"{src.description[:60]}:{k}"] = float(v)
                except (TypeError, ValueError):
                    continue
    shares: dict[str, float] = {}
    total = sum(trig_f)
    if total > 0:
        for phase in (
            "addBatch",
            "getBatch",
            "latestOffset",
            "queryPlanning",
            "walCommit",
            "commitOffsets",
            "getOffset",
        ):
            vals = [p.durations.get(phase, 0.0) for p in prog]
            shares[phase] = sum(float(v) for v in vals) / total
    bottleneck = None
    if shares:
        top = max(shares, key=lambda k: shares[k])
        if shares[top] >= 0.5:
            bottleneck = {
                "addBatch": "processing-and-sink",
                "getBatch": "source",
                "latestOffset": "source",
                "getOffset": "source",
                "queryPlanning": "planning",
                "walCommit": "commit",
                "commitOffsets": "commit",
            }[top]
    ins = [p.input_rows_per_second for p in with_input if p.input_rows_per_second is not None]
    outs = [p.processed_rows_per_second for p in with_input if p.processed_rows_per_second is not None]
    return StreamingQueryAnalysis(
        query=q,
        batches=len(prog),
        behind_batches=len(behind),
        behind_fraction=len(behind) / len(with_input) if with_input else None,
        mean_input_rps=sum(ins) / len(ins) if ins else None,
        mean_processed_rps=sum(outs) / len(outs) if outs else None,
        trigger_median_ms=median(trig_f) if trig_f else None,
        trigger_last_ms=trig_f[-1] if trig_f else None,
        trigger_slope_ms=linear_slope(trig_f) if len(trig_f) >= min_batches else None,
        interval_median_ms=interval_med,
        max_gap_ms=max_gap,
        stalled=stalled,
        state_rows=state_f,
        state_growth_monotonic=is_monotonic_increasing(state_f, min_points=min_batches),
        state_slope=linear_slope(state_f) if len(state_f) >= min_batches else None,
        watermark_stuck_batches=stuck,
        rows_dropped_by_watermark=sum(p.rows_dropped_by_watermark for p in prog),
        measured_lag=lag,
        duration_shares=shares,
        bottleneck=bottleneck,
        restarts=q.restarts,
    )


def analyze_streaming(queries: list[StreamingQuery], **kwargs: Any) -> list[StreamingQueryAnalysis]:
    return [analyze_query(q, **kwargs) for q in queries]
