"""Garbage-collection analysis over parsed GC logs and event-log GC times."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel
from ..sources.gclog import GCEvent, GCLog
from ..utils.stats import median, percentile


@dataclass
class GCAnalysis:
    log: GCLog
    pause_p50: float | None
    pause_p95: float | None
    pause_max: float | None
    full_gc_count: int
    full_gc_per_min: float | None
    gc_time_fraction: float | None
    occupancy_after_full_median: float | None
    thrashing_runs: list[list[GCEvent]] = field(default_factory=list)
    long_pauses: list[GCEvent] = field(default_factory=list)
    allocation_rate_mb_s: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.log.name,
            "format": self.log.format,
            "collector": self.log.collector,
            "events": self.log.events,
            "pauses": self.log.pauses,
            "pause_p50_ms": self.pause_p50,
            "pause_p95_ms": self.pause_p95,
            "pause_max_ms": self.pause_max,
            "full_gcs": self.full_gc_count,
            "full_gc_per_min": self.full_gc_per_min,
            "gc_time_fraction": self.gc_time_fraction,
            "occupancy_after_full_median": self.occupancy_after_full_median,
            "thrashing_runs": len(self.thrashing_runs),
            "long_pauses": [
                {"time_ms": e.time_ms, "uptime_s": e.uptime_s, "kind": e.kind, "pause_ms": e.pause_ms, "cause": e.cause}
                for e in self.long_pauses[:20]
            ],
            "flags": self.log.flags,
            "allocation_rate_mb_s": self.allocation_rate_mb_s,
            "window_s": self.log.window_s,
            "unmatched_lines": self.log.unmatched_lines,
        }


def analyze_gc_log(
    log: GCLog, *, long_pause_ms: float = 1000.0, thrash_reclaim: float = 0.10, thrash_run: int = 3
) -> GCAnalysis:
    pauses = log.pause_sample
    window = log.window_s
    fulls = log.full_events
    occ = [e.occupancy_after for e in fulls if e.occupancy_after is not None]
    runs: list[list[GCEvent]] = []
    cur: list[GCEvent] = []
    for e in fulls:
        r = e.reclaimed_fraction
        if r is not None and r < thrash_reclaim:
            cur.append(e)
        else:
            if len(cur) >= thrash_run:
                runs.append(cur)
            cur = []
    if len(cur) >= thrash_run:
        runs.append(cur)
    return GCAnalysis(
        log=log,
        pause_p50=percentile(pauses, 50) if pauses else None,
        pause_p95=percentile(pauses, 95) if pauses else None,
        pause_max=log.longest[0].pause_ms if log.longest else None,
        full_gc_count=log.full_gcs,
        full_gc_per_min=(log.full_gcs / (window / 60)) if window else None,
        gc_time_fraction=log.gc_time_fraction,
        occupancy_after_full_median=median(occ) if occ else None,
        thrashing_runs=runs,
        long_pauses=[e for e in log.longest if e.pause_ms >= long_pause_ms],
        allocation_rate_mb_s=(log.allocated_bytes / 1024**2) / window if window and log.allocated_bytes else None,
    )


@dataclass
class EventLogGC:
    """GC share of task time per stage and executor, from task metrics (no GC log needed)."""

    by_stage: dict[str, float]
    by_executor: dict[str, float]
    overall: float | None


def gc_from_model(model: ExecutionModel, min_run_ms: float = 10_000) -> EventLogGC:
    by_stage = {s.key: s.gc_time_ms / s.run_time_ms for s in model.stages if s.run_time_ms >= min_run_ms}
    by_exec = {e.executor_id: e.gc_time_ms / e.run_time_ms for e in model.executors if e.run_time_ms >= min_run_ms}
    run = sum(s.run_time_ms for s in model.stages)
    gc = sum(s.gc_time_ms for s in model.stages)
    return EventLogGC(by_stage, by_exec, gc / run if run else None)
