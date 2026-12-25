"""Normalized model of one Spark application's execution, reconstructed from evidence.

Everything here was observed in a source (an event log, the REST API, a live session).
Fields that a source did not provide stay ``None``; nothing is filled in by guesswork.
Per-task data is bounded: failed attempts are kept up to a limit, successful tasks are folded
into exact counters plus a seeded reservoir sample for quantiles.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from pydantic import BaseModel, Field


class Distribution(BaseModel):
    count: int = 0
    total: float = 0.0
    minimum: float | None = None
    maximum: float | None = None
    mean: float | None = None
    p50: float | None = None
    p75: float | None = None
    p90: float | None = None
    p95: float | None = None
    p99: float | None = None
    std: float | None = None
    cv: float | None = None  # coefficient of variation (std / mean) of the sample
    gini: float | None = None  # Gini coefficient of the sample (0 even, ->1 concentrated)
    sampled: bool = False  # quantiles come from a bounded sample, count/total/min/max are exact

    @classmethod
    def from_values(
        cls,
        values: list[float],
        *,
        count: int | None = None,
        total: float | None = None,
        minimum: float | None = None,
        maximum: float | None = None,
        sampled: bool = False,
    ) -> Distribution:
        if not values:
            return cls()
        arr = np.asarray(values, dtype=float)
        q = np.percentile(arr, [50, 75, 90, 95, 99])
        n = count if count is not None else len(values)
        t = total if total is not None else float(arr.sum())
        sample_mean = float(arr.mean())
        srt = np.sort(np.clip(arr, 0, None))
        tot = float(srt.sum())
        gini = (
            float((2 * np.sum(np.arange(1, srt.size + 1) * srt) / (srt.size * tot)) - (srt.size + 1) / srt.size)
            if tot > 0
            else 0.0
        )
        return cls(
            count=n,
            total=t,
            minimum=minimum if minimum is not None else float(arr.min()),
            maximum=maximum if maximum is not None else float(arr.max()),
            mean=t / n if n else None,
            p50=float(q[0]),
            p75=float(q[1]),
            p90=float(q[2]),
            p95=float(q[3]),
            p99=float(q[4]),
            std=float(arr.std()),
            cv=float(arr.std() / sample_mean) if sample_mean else None,
            gini=gini,
            sampled=sampled,
        )

    @property
    def max_to_median(self) -> float | None:
        if self.maximum is None or not self.p50:
            return None
        return self.maximum / self.p50


class TaskMetricsSnapshot(BaseModel):
    """Metrics of one task attempt (present for failed attempts only when Spark recorded them)."""

    run_time_ms: float | None = None
    cpu_time_ns: float | None = None
    gc_time_ms: float | None = None
    deserialize_time_ms: float | None = None
    result_size_bytes: float | None = None
    peak_execution_memory_bytes: float | None = None
    memory_spilled_bytes: float | None = None
    disk_spilled_bytes: float | None = None
    input_bytes: float | None = None
    input_records: float | None = None
    shuffle_read_bytes: float | None = None
    shuffle_read_records: float | None = None
    shuffle_fetch_wait_ms: float | None = None
    shuffle_write_bytes: float | None = None
    output_bytes: float | None = None
    executor_metrics: dict[str, float] = Field(default_factory=dict)  # "Task Executor Metrics" (Spark 3.0+)


class TaskAttempt(BaseModel):
    """One task attempt that did not succeed, or one the investigation asked to keep."""

    task_id: int
    stage_id: int
    stage_attempt: int = 0
    index: int | None = None  # partition index within the stage
    attempt: int = 0
    executor_id: str | None = None
    host: str | None = None
    launch_ms: int | None = None
    finish_ms: int | None = None
    status: str = "FAILED"  # SUCCESS, FAILED, KILLED
    reason: str = "Success"  # Task End Reason: ExceptionFailure, FetchFailed, ExecutorLostFailure, TaskKilled...
    exception_class: str | None = None
    description: str = ""  # first line(s) of the reason, redacted
    stack_trace: str | None = None  # bounded full stack trace text, redacted
    speculative: bool = False
    locality: str | None = None
    exit_caused_by_app: bool | None = None
    loss_reason: str | None = None
    kill_reason: str | None = None
    fetch_failed: dict[str, Any] | None = None  # shuffle id, map id/index, reduce id, block manager address
    metrics: TaskMetricsSnapshot = Field(default_factory=TaskMetricsSnapshot)

    @property
    def duration_ms(self) -> float | None:
        if self.launch_ms is None or not self.finish_ms:
            return None
        return float(self.finish_ms - self.launch_ms)

    @property
    def key(self) -> str:
        return f"{self.stage_id}.{self.stage_attempt}:{self.index}.{self.attempt}"


class SlowTask(BaseModel):
    task_id: int
    index: int | None
    executor_id: str | None
    host: str | None
    duration_ms: float
    launch_ms: int | None = None
    input_bytes: float | None = None
    shuffle_read_bytes: float | None = None
    records: float | None = None
    gc_time_ms: float | None = None
    speculative: bool = False
    status: str = "SUCCESS"


class StageAttempt(BaseModel):
    stage_id: int
    attempt: int = 0
    name: str = ""
    details: str = ""  # call site (first lines)
    num_tasks: int = 0
    parent_ids: list[int] = Field(default_factory=list)
    rdd_names: list[str] = Field(default_factory=list)
    submission_ms: int | None = None
    completion_ms: int | None = None
    first_launch_ms: int | None = None
    status: str = "PENDING"  # PENDING, ACTIVE, COMPLETE, FAILED, SKIPPED
    failure_reason: str | None = None
    job_ids: list[int] = Field(default_factory=list)
    sql_execution_id: int | None = None
    # task counters (exact)
    tasks_ended: int = 0
    succeeded: int = 0
    failed: int = 0
    killed: int = 0
    speculative_launched: int = 0
    speculative_succeeded: int = 0
    failure_reasons: dict[str, int] = Field(default_factory=dict)
    exception_classes: dict[str, int] = Field(default_factory=dict)
    failed_partitions: dict[int, int] = Field(default_factory=dict)  # index -> failed attempts (bounded)
    failures_by_executor: dict[str, int] = Field(default_factory=dict)
    tasks_by_executor: dict[str, int] = Field(default_factory=dict)
    locality: dict[str, int] = Field(default_factory=dict)
    # metric sums over all attempts that reported metrics (exact)
    run_time_ms: float = 0.0
    cpu_time_ns: float = 0.0
    gc_time_ms: float = 0.0
    deserialize_time_ms: float = 0.0
    memory_spilled_bytes: float = 0.0
    disk_spilled_bytes: float = 0.0
    input_bytes: float = 0.0
    input_records: float = 0.0
    output_bytes: float = 0.0
    output_records: float = 0.0
    shuffle_read_bytes: float = 0.0
    shuffle_remote_read_bytes: float = 0.0
    shuffle_read_records: float = 0.0
    shuffle_fetch_wait_ms: float = 0.0
    shuffle_write_bytes: float = 0.0
    shuffle_write_records: float = 0.0
    shuffle_write_time_ns: float = 0.0
    failed_task_time_ms: float = 0.0  # wall time of failed and killed attempts (wasted work)
    # distributions over successful attempts (sampled quantiles, exact count/min/max)
    duration: Distribution = Field(default_factory=Distribution)
    input_dist: Distribution = Field(default_factory=Distribution)
    shuffle_read_dist: Distribution = Field(default_factory=Distribution)
    shuffle_write_dist: Distribution = Field(default_factory=Distribution)
    result_size: Distribution = Field(default_factory=Distribution)
    peak_execution_memory: Distribution = Field(default_factory=Distribution)
    records_dist: Distribution = Field(default_factory=Distribution)
    slowest: list[SlowTask] = Field(default_factory=list)  # top-N by duration
    executor_peaks: dict[str, float] = Field(default_factory=dict)  # max of task executor metrics
    accumulables: dict[str, float] = Field(default_factory=dict)  # named stage accumulables

    @property
    def key(self) -> str:
        return f"{self.stage_id}.{self.attempt}"

    @property
    def label(self) -> str:
        return f"stage {self.stage_id} (attempt {self.attempt})"

    @property
    def duration_ms(self) -> float | None:
        if self.submission_ms is None or self.completion_ms is None:
            return None
        return float(self.completion_ms - self.submission_ms)

    @property
    def gc_ratio(self) -> float | None:
        return self.gc_time_ms / self.run_time_ms if self.run_time_ms > 0 else None

    @property
    def max_attempts_of_one_partition(self) -> int:
        return max(self.failed_partitions.values(), default=0)


class Job(BaseModel):
    job_id: int
    submission_ms: int | None = None
    completion_ms: int | None = None
    stage_ids: list[int] = Field(default_factory=list)
    result: str = "UNKNOWN"  # SUCCEEDED, FAILED, UNKNOWN (no JobEnd seen)
    failure: str | None = None
    description: str = ""
    job_group: str | None = None
    sql_execution_id: int | None = None

    @property
    def duration_ms(self) -> float | None:
        if self.submission_ms is None or self.completion_ms is None:
            return None
        return float(self.completion_ms - self.submission_ms)


class ExclusionEvent(BaseModel):
    time_ms: int | None = None
    scope: str = "executor"  # executor, node, executor-for-stage, node-for-stage
    target: str = ""
    task_failures: int | None = None
    stage: str | None = None
    lifted: bool = False


class Executor(BaseModel):
    executor_id: str
    host: str | None = None
    cores: int | None = None
    resource_profile_id: int | None = None
    request_ms: int | None = None
    registration_ms: int | None = None
    added_ms: int | None = None
    removed_ms: int | None = None
    removed_reason: str | None = None
    max_storage_memory: float | None = None
    peak_metrics: dict[str, float] = Field(default_factory=dict)
    tasks_started: int = 0
    tasks_ended: int = 0
    tasks_failed: int = 0
    tasks_running_at_removal: int = 0
    failure_reasons: dict[str, int] = Field(default_factory=dict)
    gc_time_ms: float = 0.0
    run_time_ms: float = 0.0
    excluded: list[ExclusionEvent] = Field(default_factory=list)
    log_urls: dict[str, str] = Field(default_factory=dict)
    block_manager_removed_ms: int | None = None

    @property
    def is_driver(self) -> bool:
        return self.executor_id == "driver"

    @property
    def lifetime_ms(self) -> float | None:
        if self.added_ms is None or self.removed_ms is None:
            return None
        return float(self.removed_ms - self.added_ms)


class SQLOperator(BaseModel):
    node_id: int
    name: str
    depth: int = 0
    desc: str = ""  # first characters of the operator's simpleString (redacted)
    metrics: dict[str, float] = Field(default_factory=dict)  # observed SQL metric values (accumulators)


class SQLExecution(BaseModel):
    execution_id: int
    root_execution_id: int | None = None
    description: str = ""  # redacted when SQL literal redaction is on
    details: str = ""  # call site
    start_ms: int | None = None
    end_ms: int | None = None
    error_message: str | None = None
    job_ids: list[int] = Field(default_factory=list)
    operators: list[SQLOperator] = Field(default_factory=list)  # initial plan, bounded
    final_operators: list[SQLOperator] = Field(default_factory=list)  # last AQE plan, bounded
    plan_fingerprint: str | None = None
    final_plan_fingerprint: str | None = None
    aqe_updates: int = 0
    physical_plan_text: str = ""  # bounded, redacted
    modified_configs: dict[str, str] = Field(default_factory=dict)

    @property
    def failed(self) -> bool:
        return bool(self.error_message)

    @property
    def operator_names(self) -> list[str]:
        return [o.name for o in (self.final_operators or self.operators)]


class StreamingSource(BaseModel):
    description: str = ""
    start_offset: Any = None
    end_offset: Any = None
    latest_offset: Any = None
    num_input_rows: float | None = None
    input_rows_per_second: float | None = None
    processed_rows_per_second: float | None = None
    metrics: dict[str, Any] = Field(default_factory=dict)


class StateOperator(BaseModel):
    name: str = ""
    num_rows_total: float | None = None
    num_rows_updated: float | None = None
    memory_used_bytes: float | None = None
    num_rows_dropped_by_watermark: float | None = None
    num_shuffle_partitions: float | None = None
    custom_metrics: dict[str, float] = Field(default_factory=dict)


class StreamingProgress(BaseModel):
    query_id: str
    run_id: str = ""
    name: str | None = None
    batch_id: int = 0
    timestamp: str = ""
    timestamp_ms: int | None = None
    batch_duration_ms: float | None = None
    num_input_rows: float | None = None
    input_rows_per_second: float | None = None
    processed_rows_per_second: float | None = None
    durations: dict[str, float] = Field(default_factory=dict)  # addBatch, getBatch, latestOffset, triggerExecution...
    watermark: str | None = None
    state_operators: list[StateOperator] = Field(default_factory=list)
    sources: list[StreamingSource] = Field(default_factory=list)
    sink: str = ""
    sink_output_rows: float | None = None

    @property
    def state_rows(self) -> float | None:
        vals = [s.num_rows_total for s in self.state_operators if s.num_rows_total is not None]
        return sum(vals) if vals else None

    @property
    def state_memory(self) -> float | None:
        vals = [s.memory_used_bytes for s in self.state_operators if s.memory_used_bytes is not None]
        return sum(vals) if vals else None

    @property
    def rows_dropped_by_watermark(self) -> float:
        return sum(s.num_rows_dropped_by_watermark or 0 for s in self.state_operators)


class StreamingQuery(BaseModel):
    query_id: str
    run_ids: list[str] = Field(default_factory=list)
    name: str | None = None
    started_ms: list[int] = Field(default_factory=list)
    terminated_ms: int | None = None
    exception: str | None = None
    error_class: str | None = None
    progress: list[StreamingProgress] = Field(default_factory=list)  # bounded (most recent kept)
    progress_dropped: int = 0

    @property
    def restarts(self) -> int:
        return max(0, len(self.run_ids) - 1)


class EnvironmentInfo(BaseModel):
    spark_properties: dict[str, str] = Field(default_factory=dict)  # redacted
    hadoop_properties: dict[str, str] = Field(default_factory=dict)  # redacted, subset
    system_properties: dict[str, str] = Field(default_factory=dict)  # redacted, subset
    jvm: dict[str, str] = Field(default_factory=dict)
    classpath_jars: list[str] = Field(default_factory=list)  # file names only, bounded
    # jar name -> "user", "system" or "spark-distribution" (see utils.classpath); empty when unknown
    classpath_origins: dict[str, str] = Field(default_factory=dict)
    python: dict[str, str] = Field(default_factory=dict)  # from environment snapshots, when available
    packages: dict[str, str] = Field(default_factory=dict)  # python distribution -> version (snapshots)
    resource_profiles: dict[int, dict[str, Any]] = Field(default_factory=dict)

    def conf(self, key: str, default: str | None = None) -> str | None:
        return self.spark_properties.get(key, default)

    @property
    def java_version(self) -> str | None:
        return self.jvm.get("Java Version") or self.system_properties.get("java.version")


class ApplicationInfo(BaseModel):
    app_id: str | None = None
    app_name: str = ""
    attempt_id: str | None = None
    spark_version: str | None = None
    user: str | None = None
    start_ms: int | None = None
    end_ms: int | None = None
    ended: bool = False  # SparkListenerApplicationEnd observed
    in_progress: bool = False  # the log is marked in progress (.inprogress / appstatus)
    master: str | None = None
    deploy_mode: str | None = None
    driver_log_urls: dict[str, str] = Field(default_factory=dict)

    @property
    def duration_ms(self) -> float | None:
        if self.start_ms is None or self.end_ms is None:
            return None
        return float(self.end_ms - self.start_ms)


class ParseDiagnostics(BaseModel):
    files: list[str] = Field(default_factory=list)
    codec: str | None = None
    rolling: bool = False
    bytes_read: int = 0
    lines_read: int = 0
    events_parsed: int = 0
    malformed_lines: int = 0
    malformed_examples: list[str] = Field(default_factory=list)
    unknown_events: dict[str, int] = Field(default_factory=dict)
    unknown_event_samples: dict[str, dict[str, Any]] = Field(default_factory=dict)  # preserved raw, bounded
    unknown_fields: dict[str, list[str]] = Field(default_factory=dict)  # event type -> unseen keys
    truncated_final_line: bool = False
    in_progress: bool = False
    limit_reached: str | None = None
    task_failures_dropped: int = 0
    first_event_ms: int | None = None
    last_event_ms: int | None = None
    out_of_order_events: int = 0
    notes: list[str] = Field(default_factory=list)


class ResourceRequest(BaseModel):
    profile_id: int
    executor: dict[str, float] = Field(default_factory=dict)  # memory (MiB), cores, memoryOverhead, offHeap...
    task: dict[str, float] = Field(default_factory=dict)


class UnschedulableEvent(BaseModel):
    time_ms: int | None = None
    stage_id: int | None = None
    stage_attempt: int | None = None
    removed: bool = False


class ExecutionModel(BaseModel):
    """Reconstructed execution of one application (one attempt)."""

    app: ApplicationInfo = Field(default_factory=ApplicationInfo)
    environment: EnvironmentInfo = Field(default_factory=EnvironmentInfo)
    jobs: list[Job] = Field(default_factory=list)
    stages: list[StageAttempt] = Field(default_factory=list)
    executors: list[Executor] = Field(default_factory=list)
    task_failures: list[TaskAttempt] = Field(default_factory=list)
    sql: list[SQLExecution] = Field(default_factory=list)
    streaming: list[StreamingQuery] = Field(default_factory=list)
    unschedulable: list[UnschedulableEvent] = Field(default_factory=list)
    node_exclusions: list[ExclusionEvent] = Field(default_factory=list)
    diagnostics: ParseDiagnostics = Field(default_factory=ParseDiagnostics)
    capabilities: list[str] = Field(default_factory=list)
    source: str = ""

    # ------------------------------------------------------------------ lookups
    def stage(self, stage_id: int, attempt: int | None = None) -> StageAttempt | None:
        cands = [s for s in self.stages if s.stage_id == stage_id and (attempt is None or s.attempt == attempt)]
        return max(cands, key=lambda s: s.attempt) if cands else None

    def stage_attempts(self, stage_id: int) -> list[StageAttempt]:
        return sorted((s for s in self.stages if s.stage_id == stage_id), key=lambda s: s.attempt)

    def job(self, job_id: int) -> Job | None:
        return next((j for j in self.jobs if j.job_id == job_id), None)

    def executor(self, executor_id: str) -> Executor | None:
        return next((e for e in self.executors if e.executor_id == executor_id), None)

    def sql_execution(self, execution_id: int) -> SQLExecution | None:
        return next((s for s in self.sql if s.execution_id == execution_id), None)

    @property
    def failed_jobs(self) -> list[Job]:
        return [j for j in self.jobs if j.result == "FAILED"]

    @property
    def failed_stages(self) -> list[StageAttempt]:
        return [s for s in self.stages if s.status == "FAILED"]

    @property
    def worker_executors(self) -> list[Executor]:
        return [e for e in self.executors if not e.is_driver]

    @property
    def removed_executors(self) -> list[Executor]:
        return [e for e in self.worker_executors if e.removed_ms is not None]

    @property
    def is_local_mode(self) -> bool:
        master = self.app.master or self.environment.conf("spark.master") or ""
        return master.startswith("local")

    def has(self, capability: str) -> bool:
        return capability in self.capabilities

    def conf(self, key: str, default: str | None = None) -> str | None:
        return self.environment.conf(key, default)
