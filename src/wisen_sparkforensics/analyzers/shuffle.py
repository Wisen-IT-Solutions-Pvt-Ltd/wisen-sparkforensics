"""Shuffle forensics: fetch-failure origin, propagation, volumes and imbalance.

A fetch failure names the block manager (executor) it could not read from. If that executor was
removed before the fetch failed, the fetch failure is a consequence of the executor loss; if it
was still registered, the fetch failure is an initiating shuffle/network problem.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel, TaskAttempt


@dataclass
class FetchFailureView:
    task: TaskAttempt
    source_executor: str | None
    source_removed_ms: int | None
    consequence_of_loss: bool | None  # None: the source executor is unknown
    shuffle_id: int | None


@dataclass
class ShuffleAnalysis:
    fetch_failures: list[FetchFailureView] = field(default_factory=list)
    by_source_executor: Counter[str] = field(default_factory=Counter)
    by_shuffle: Counter[int] = field(default_factory=Counter)
    stages_with_fetch_failures: set[str] = field(default_factory=set)
    total_shuffle_read: float = 0.0
    total_shuffle_write: float = 0.0
    total_remote_read: float = 0.0
    service_enabled: bool = False
    shuffle_tracking: bool = False

    @property
    def initiating(self) -> list[FetchFailureView]:
        return [f for f in self.fetch_failures if f.consequence_of_loss is False]

    @property
    def consequential(self) -> list[FetchFailureView]:
        return [f for f in self.fetch_failures if f.consequence_of_loss is True]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fetch_failures": len(self.fetch_failures),
            "after_executor_loss": len(self.consequential),
            "without_executor_loss": len(self.initiating),
            "by_source_executor": dict(self.by_source_executor.most_common(20)),
            "by_shuffle": {str(k): v for k, v in self.by_shuffle.most_common(20)},
            "total_shuffle_read": self.total_shuffle_read,
            "total_shuffle_write": self.total_shuffle_write,
            "external_shuffle_service": self.service_enabled,
        }


def analyze_shuffle(model: ExecutionModel, *, skew_tolerance_ms: int = 5000) -> ShuffleAnalysis:
    out = ShuffleAnalysis(
        service_enabled=(model.conf("spark.shuffle.service.enabled", "false") or "").lower() == "true",
        shuffle_tracking=(model.conf("spark.dynamicAllocation.shuffleTracking.enabled", "false") or "").lower()
        == "true",
    )
    removed = {e.executor_id: e.removed_ms for e in model.executors if e.removed_ms is not None}
    for t in model.task_failures:
        if t.reason != "FetchFailed":
            continue
        ff = t.fetch_failed or {}
        src = ff.get("executor_id")
        rm = removed.get(src) if src else None
        if src is None:
            cons = None
        elif rm is not None and t.finish_ms is not None and rm <= t.finish_ms + skew_tolerance_ms:
            cons = True
        else:
            cons = False
        out.fetch_failures.append(FetchFailureView(t, src, rm, cons, ff.get("shuffle_id")))
        if src:
            out.by_source_executor[src] += 1
        if ff.get("shuffle_id") is not None:
            out.by_shuffle[int(ff["shuffle_id"])] += 1
        out.stages_with_fetch_failures.add(f"{t.stage_id}.{t.stage_attempt}")
    for st in model.stages:
        out.total_shuffle_read += st.shuffle_read_bytes
        out.total_shuffle_write += st.shuffle_write_bytes
        out.total_remote_read += st.shuffle_remote_read_bytes
    return out
