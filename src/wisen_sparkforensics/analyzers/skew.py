"""Data-skew investigation: is a slow stage skewed data, a slow executor, or something else?

For each stage the analysis compares the slowest tasks with the stage median:

* slow tasks that also read much more data than the median -> **data skew** (or uneven
  partitioning when the extra data is file input in a scan stage);
* slow tasks with median-sized input concentrated on one executor or host -> **slow executor /
  infrastructure**;
* slow tasks with median-sized input spread over executors and low CPU share -> **external
  latency or contention** (the task waited on something);
* slow tasks with high GC time -> **memory pressure** rather than data volume.

Only the slowest tasks (kept by the parser) carry per-task data; the verdict says when the
evidence was too thin to decide.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel, StageAttempt


@dataclass
class SkewStats:
    stage: StageAttempt
    tasks: int
    duration_median: float | None
    duration_max: float | None
    duration_p99: float | None
    max_to_median: float | None
    cv: float | None
    gini: float | None
    data_max_to_median: float | None  # shuffle read or input bytes
    data_metric: str
    slow_tasks: int
    slow_data_ratio: float | None  # median(data of slow tasks) / stage median data
    slow_executor_share: float | None  # share of slow tasks on the most common executor
    slow_executor: str | None
    slow_gc_share: float | None  # mean GC time / duration of slow tasks
    cpu_share: float | None  # stage cpu time / run time
    verdict: (
        str  # data-skew, uneven-input, slow-executor, external-latency, gc-pressure, speculation, none, insufficient
    )
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if k != "stage"}
        d["stage"] = self.stage.key
        return d


@dataclass
class SkewAnalysis:
    stages: list[SkewStats] = field(default_factory=list)
    aqe_skew_join: bool | None = None
    aqe_enabled: bool | None = None

    def skewed(self) -> list[SkewStats]:
        return [s for s in self.stages if s.verdict in ("data-skew", "uneven-input")]

    def stats_for(self, key: str) -> SkewStats | None:
        return next((s for s in self.stages if s.stage.key == key), None)


def analyze_skew(
    model: ExecutionModel,
    *,
    min_tasks: int = 8,
    ratio: float = 4.0,
    min_max_ms: float = 30_000,
    data_ratio: float = 3.0,
) -> SkewAnalysis:
    aqe = model.conf("spark.sql.adaptive.enabled")
    sj = model.conf("spark.sql.adaptive.skewJoin.enabled")
    out = SkewAnalysis(
        aqe_enabled=None if aqe is None else aqe.lower() == "true",
        aqe_skew_join=None if sj is None else sj.lower() == "true",
    )
    for st in model.stages:
        d = st.duration
        if d.count < min_tasks or not d.p50 or d.maximum is None:
            continue
        use_shuffle = st.shuffle_read_dist.count > 0 and (st.shuffle_read_dist.total or 0) > 0
        data = st.shuffle_read_dist if use_shuffle else st.input_dist
        data_med = data.p50 or 0.0
        m2m = d.maximum / d.p50
        slow = [t for t in st.slowest if t.duration_ms >= ratio * d.p50]
        slow_data = [((t.shuffle_read_bytes if use_shuffle else t.input_bytes) or 0.0) for t in slow]
        slow_data_ratio = None
        if slow_data and data_med > 0:
            slow_data_ratio = sorted(slow_data)[len(slow_data) // 2] / data_med
        execs = Counter(t.executor_id for t in slow if t.executor_id)
        top_exec, top_n = execs.most_common(1)[0] if execs else (None, 0)
        exec_share = top_n / len(slow) if slow else None
        gc_share = None
        if slow:
            vals = [(t.gc_time_ms or 0) / t.duration_ms for t in slow if t.duration_ms]
            gc_share = sum(vals) / len(vals) if vals else None
        cpu_share = (st.cpu_time_ns / 1e6) / st.run_time_ms if st.run_time_ms > 0 and st.cpu_time_ns > 0 else None
        stats = SkewStats(
            stage=st,
            tasks=d.count,
            duration_median=d.p50,
            duration_max=d.maximum,
            duration_p99=d.p99,
            max_to_median=m2m,
            cv=d.cv,
            gini=d.gini,
            data_max_to_median=(data.maximum / data_med) if data_med and data.maximum is not None else None,
            data_metric="shuffle read bytes" if use_shuffle else "input bytes",
            slow_tasks=len(slow),
            slow_data_ratio=slow_data_ratio,
            slow_executor_share=exec_share,
            slow_executor=top_exec,
            slow_gc_share=gc_share,
            cpu_share=cpu_share,
            verdict="none",
        )
        if m2m < ratio or d.maximum < min_max_ms:
            stats.explanation = (
                f"max/median {m2m:.1f} (threshold {ratio}) or slowest task under {min_max_ms / 1000:.0f} s"
            )
            out.stages.append(stats)
            continue
        many_executors = len({e for e in st.tasks_by_executor if e != "driver"}) >= 2
        if slow_data_ratio is not None and slow_data_ratio >= data_ratio:
            stats.verdict = "data-skew" if use_shuffle else "uneven-input"
            stats.explanation = f"the slowest tasks read {slow_data_ratio:.1f}x the median {stats.data_metric}: the extra time follows the data"
        elif gc_share is not None and gc_share >= 0.3:
            stats.verdict = "gc-pressure"
            stats.explanation = f"slow tasks spent {gc_share:.0%} of their time in GC with ordinary data sizes"
        elif exec_share is not None and exec_share >= 0.75 and len(slow) >= 2 and many_executors:
            stats.verdict = "slow-executor"
            stats.explanation = f"{exec_share:.0%} of slow tasks ran on executor {top_exec} with ordinary data sizes"
        elif slow_data_ratio is not None and slow_data_ratio < 1.5 and cpu_share is not None and cpu_share < 0.5:
            stats.verdict = "external-latency"
            stats.explanation = (
                f"slow tasks read ordinary amounts of data and the stage used CPU only {cpu_share:.0%} of its run time: "
                "tasks waited (I/O, external service, locks)"
            )
        elif any(t.speculative for t in slow):
            stats.verdict = "speculation"
            stats.explanation = "the slowest attempts were speculative copies"
        else:
            stats.verdict = "insufficient"
            stats.explanation = "duration is uneven but the per-task evidence does not show why"
        out.stages.append(stats)
    return out
