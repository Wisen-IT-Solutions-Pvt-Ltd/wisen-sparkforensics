"""Task failure analysis: attempts per partition, retry storms, clustering, stragglers, speculation.

Attempts of the same partition are not independent failures: the analysis counts distinct
failed partitions separately from failed attempts, and treats a killed attempt whose partition
succeeded on another attempt (speculation) as neither a failure nor a loss.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel, StageAttempt, TaskAttempt


@dataclass
class PartitionHistory:
    stage_id: int
    index: int
    attempts: list[TaskAttempt] = field(default_factory=list)

    @property
    def reasons(self) -> Counter[str]:
        return Counter(a.reason for a in self.attempts if a.status == "FAILED")

    @property
    def executors(self) -> set[str]:
        return {a.executor_id for a in self.attempts if a.executor_id and a.status == "FAILED"}


@dataclass
class RetryStorm:
    start_ms: int
    end_ms: int
    failures: int
    stages: list[str]


@dataclass
class TaskAnalysis:
    partitions: dict[tuple[int, int], PartitionHistory]
    failed_attempts: int
    distinct_failed_partitions: int
    clusters: Counter[tuple[str, str]]  # (executor, reason) -> failed attempts
    storms: list[RetryStorm]
    speculative_killed: int  # killed attempts whose partition had a successful attempt
    failures_by_reason: Counter[str]
    repeated_partitions: list[PartitionHistory]  # partitions that failed on >= 2 attempts

    def to_dict(self) -> dict[str, Any]:
        return {
            "failed_attempts": self.failed_attempts,
            "distinct_failed_partitions": self.distinct_failed_partitions,
            "failures_by_reason": dict(self.failures_by_reason),
            "speculative_killed": self.speculative_killed,
            "retry_storms": [s.__dict__ for s in self.storms[:10]],
            "top_clusters": [{"executor": k[0], "reason": k[1], "count": v} for k, v in self.clusters.most_common(10)],
            "repeated_partitions": [
                {
                    "stage": p.stage_id,
                    "partition": p.index,
                    "attempts": len(p.attempts),
                    "executors": sorted(p.executors),
                }
                for p in self.repeated_partitions[:20]
            ],
        }


def analyze_tasks(
    model: ExecutionModel, *, storm_window_ms: int = 60_000, storm_min_failures: int = 20
) -> TaskAnalysis:
    parts: dict[tuple[int, int], PartitionHistory] = {}
    clusters: Counter[tuple[str, str]] = Counter()
    reasons: Counter[str] = Counter()
    failed = [t for t in model.task_failures if t.status == "FAILED"]
    for t in model.task_failures:
        if t.index is None:
            continue
        ph = parts.setdefault((t.stage_id, t.index), PartitionHistory(t.stage_id, t.index))
        ph.attempts.append(t)
    for t in failed:
        clusters[(t.executor_id or "?", t.reason)] += 1
        reasons[t.reason] += 1
    # speculative kills: killed attempts are not failures; count them for the record
    spec_killed = sum(
        1
        for t in model.task_failures
        if t.status == "KILLED" and (t.speculative or "another attempt succeeded" in (t.kill_reason or ""))
    )
    times = sorted(t.finish_ms for t in failed if t.finish_ms is not None)
    storms: list[RetryStorm] = []
    i = 0
    for j in range(len(times)):
        while times[j] - times[i] > storm_window_ms:
            i += 1
        if j - i + 1 >= storm_min_failures:
            if storms and times[i] <= storms[-1].end_ms:
                storms[-1].end_ms = times[j]
            else:
                storms.append(RetryStorm(times[i], times[j], 0, []))
    for storm in storms:
        window = [t for t in failed if t.finish_ms is not None and storm.start_ms <= t.finish_ms <= storm.end_ms]
        storm.failures = len(window)
        storm.stages = sorted({f"{t.stage_id}.{t.stage_attempt}" for t in window})
    # partitions from stage counters when the failure list was truncated
    distinct = sum(len(s.failed_partitions) for s in model.stages)
    repeated = sorted(
        (p for p in parts.values() if sum(1 for a in p.attempts if a.status == "FAILED") >= 2),
        key=lambda p: -len(p.attempts),
    )
    return TaskAnalysis(
        partitions=parts,
        failed_attempts=sum(s.failed for s in model.stages) or len(failed),
        distinct_failed_partitions=distinct or len({(t.stage_id, t.index) for t in failed}),
        clusters=clusters,
        storms=storms,
        speculative_killed=spec_killed,
        failures_by_reason=reasons,
        repeated_partitions=repeated,
    )


def stragglers(stage: StageAttempt, *, ratio: float = 3.0) -> list[dict[str, Any]]:
    """Slow successful tasks: duration at least ``ratio`` times the stage median."""
    med = stage.duration.p50
    if not med:
        return []
    return [
        {
            "task_id": t.task_id,
            "index": t.index,
            "executor": t.executor_id,
            "duration_ms": t.duration_ms,
            "ratio": t.duration_ms / med,
            "input_bytes": t.input_bytes,
            "shuffle_read_bytes": t.shuffle_read_bytes,
            "speculative": t.speculative,
        }
        for t in stage.slowest
        if t.duration_ms >= ratio * med
    ]


def failures_by_partition(model: ExecutionModel, stage_id: int) -> dict[int, int]:
    out: dict[int, int] = defaultdict(int)
    for s in model.stage_attempts(stage_id):
        for k, v in s.failed_partitions.items():
            out[k] += v
    return dict(out)
