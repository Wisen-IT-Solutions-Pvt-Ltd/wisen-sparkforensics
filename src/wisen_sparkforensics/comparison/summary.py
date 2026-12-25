"""Run summaries: compact, comparable descriptions of one execution (the history unit).

A summary carries a *workload fingerprint* (application name plus the normalized call sites of
its stages) so comparisons between unrelated applications can be refused instead of producing
misleading differences.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from ..drift.config import snapshot
from ..models.common import SCHEMA_VERSION
from ..models.execution import ExecutionModel

_CALLSITE = re.compile(r"^(?P<op>\w+) at (?P<file>[\w./\\-]+?)(?::\d+)?$")


def normalize_stage_name(name: str) -> str:
    """``count at job.py:42`` -> ``count at job.py`` (line numbers change between releases)."""
    m = _CALLSITE.match(name.strip())
    if m:
        return f"{m.group('op')} at {m.group('file').replace(chr(92), '/').rsplit('/', 1)[-1]}"
    return re.sub(r"\d+", "N", name.strip())[:120]


class StageSummary(BaseModel):
    signature: str
    occurrences: int = 0
    duration_ms: float = 0.0
    tasks: int = 0
    failed_tasks: int = 0
    shuffle_read_bytes: float = 0.0
    shuffle_write_bytes: float = 0.0
    input_bytes: float = 0.0
    output_bytes: float = 0.0
    spill_bytes: float = 0.0
    gc_ms: float = 0.0
    run_ms: float = 0.0
    max_task_ms: float | None = None
    median_task_ms: float | None = None


class RunSummary(BaseModel):
    schema_version: str = SCHEMA_VERSION
    kind: str = "wisen-sparkforensics/run-summary"
    workload_fingerprint: str
    application_id: str | None = None
    application_name: str = ""
    label: str = ""
    spark_version: str | None = None
    java_version: str | None = None
    start_ms: int | None = None
    duration_ms: float | None = None
    status: str = "unknown"  # succeeded, failed, incomplete
    jobs: int = 0
    failed_jobs: int = 0
    stages: int = 0
    failed_stages: int = 0
    stage_retries: int = 0
    tasks: int = 0
    failed_tasks: int = 0
    killed_tasks: int = 0
    executors: int = 0
    lost_executors: int = 0
    input_bytes: float = 0.0
    output_bytes: float = 0.0
    shuffle_read_bytes: float = 0.0
    shuffle_write_bytes: float = 0.0
    spill_bytes: float = 0.0
    gc_ms: float = 0.0
    run_ms: float = 0.0
    max_heap_peak: float | None = None
    settings: dict[str, str] = Field(default_factory=dict)
    plan_fingerprints: list[str] = Field(default_factory=list)
    exception_fingerprints: list[str] = Field(default_factory=list)
    stage_summaries: dict[str, StageSummary] = Field(default_factory=dict)
    packages: dict[str, str] = Field(default_factory=dict)
    jars: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    extra: dict[str, Any] = Field(default_factory=dict)


def workload_fingerprint(model: ExecutionModel) -> str:
    sigs = sorted({normalize_stage_name(s.name) for s in model.stages})
    base = (model.app.app_name or "") + "|" + "|".join(sigs[:200])
    return "wl:" + hashlib.sha256(base.encode()).hexdigest()[:16]


def summarize(
    model: ExecutionModel,
    *,
    label: str = "",
    exception_fingerprints: list[str] | None = None,
    packages: dict[str, str] | None = None,
) -> RunSummary:
    status = "incomplete" if not model.app.ended else ("failed" if model.failed_jobs else "succeeded")
    stages: dict[str, StageSummary] = {}
    for st in model.stages:
        sig = normalize_stage_name(st.name)
        s = stages.setdefault(sig, StageSummary(signature=sig))
        s.occurrences += 1
        s.duration_ms += st.duration_ms or 0
        s.tasks += st.tasks_ended
        s.failed_tasks += st.failed
        s.shuffle_read_bytes += st.shuffle_read_bytes
        s.shuffle_write_bytes += st.shuffle_write_bytes
        s.input_bytes += st.input_bytes
        s.output_bytes += st.output_bytes
        s.spill_bytes += st.disk_spilled_bytes
        s.gc_ms += st.gc_time_ms
        s.run_ms += st.run_time_ms
        if st.duration.maximum is not None:
            s.max_task_ms = max(s.max_task_ms or 0, st.duration.maximum)
        if st.duration.p50 is not None:
            s.median_task_ms = st.duration.p50
    heaps = [float(v) for e in model.worker_executors if (v := e.peak_metrics.get("JVMHeapMemory"))]
    env = model.environment
    return RunSummary(
        workload_fingerprint=workload_fingerprint(model),
        application_id=model.app.app_id,
        application_name=model.app.app_name,
        label=label,
        spark_version=model.app.spark_version,
        java_version=env.java_version,
        start_ms=model.app.start_ms,
        duration_ms=model.app.duration_ms,
        status=status,
        jobs=len(model.jobs),
        failed_jobs=len(model.failed_jobs),
        stages=len({s.stage_id for s in model.stages}),
        failed_stages=len(model.failed_stages),
        stage_retries=sum(1 for s in model.stages if s.attempt > 0),
        tasks=sum(s.tasks_ended for s in model.stages),
        failed_tasks=sum(s.failed for s in model.stages),
        killed_tasks=sum(s.killed for s in model.stages),
        executors=len(model.worker_executors) or len(model.executors),
        lost_executors=len(model.removed_executors),
        input_bytes=sum(s.input_bytes for s in model.stages),
        output_bytes=sum(s.output_bytes for s in model.stages),
        shuffle_read_bytes=sum(s.shuffle_read_bytes for s in model.stages),
        shuffle_write_bytes=sum(s.shuffle_write_bytes for s in model.stages),
        spill_bytes=sum(s.disk_spilled_bytes for s in model.stages),
        gc_ms=sum(s.gc_time_ms for s in model.stages),
        run_ms=sum(s.run_time_ms for s in model.stages),
        max_heap_peak=max(heaps) if heaps else None,
        settings=snapshot(env.spark_properties),
        plan_fingerprints=sorted(
            {q.final_plan_fingerprint or q.plan_fingerprint for q in model.sql if q.plan_fingerprint}
        )[:500],
        exception_fingerprints=sorted(set(exception_fingerprints or []))[:200],
        stage_summaries=stages,
        packages=dict(packages or env.packages),
        jars=env.classpath_jars[:2000],
    )
