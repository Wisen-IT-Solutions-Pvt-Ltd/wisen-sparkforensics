"""Streaming, bounded-memory parser: Spark listener events -> :class:`ExecutionModel`.

Memory does not grow with the number of tasks: per stage the parser keeps exact counters and
sums, a seeded reservoir sample for quantiles and the slowest N tasks. Failed task attempts are
kept with full detail up to ``limits.max_task_failures``; beyond that they are still counted.
Unknown event types are counted and a few raw samples are preserved (redacted), and unexpected
fields of known events are recorded, so newer Spark versions degrade gracefully.

Every timestamp in a Spark event log comes from the driver's clock, so the ordering of events
inside one log is consistent even when executor clocks drift.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import random
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..config import Limits
from ..models.execution import (
    ApplicationInfo,
    Distribution,
    EnvironmentInfo,
    ExclusionEvent,
    ExecutionModel,
    Executor,
    Job,
    ParseDiagnostics,
    SlowTask,
    SQLExecution,
    SQLOperator,
    StageAttempt,
    StreamingQuery,
    TaskAttempt,
    TaskMetricsSnapshot,
    UnschedulableEvent,
)
from ..security.redaction import Redactor
from ..utils.classpath import jar_origins
from ..utils.units import parse_iso_ms
from .index import TaskIndex
from .progress import num, parse_progress

SQL_START = "org.apache.spark.sql.execution.ui.SparkListenerSQLExecutionStart"
SQL_END = "org.apache.spark.sql.execution.ui.SparkListenerSQLExecutionEnd"
SQL_AQE_UPDATE = "org.apache.spark.sql.execution.ui.SparkListenerSQLAdaptiveExecutionUpdate"
SQL_AQE_METRICS = "org.apache.spark.sql.execution.ui.SparkListenerSQLAdaptiveSQLMetricUpdates"
SQL_DRIVER_ACCUM = "org.apache.spark.sql.execution.ui.SparkListenerDriverAccumUpdates"
STREAM_STARTED = "org.apache.spark.sql.streaming.StreamingQueryListener$QueryStartedEvent"
STREAM_PROGRESS = "org.apache.spark.sql.streaming.StreamingQueryListener$QueryProgressEvent"
STREAM_TERMINATED = "org.apache.spark.sql.streaming.StreamingQueryListener$QueryTerminatedEvent"
STREAM_IDLE = "org.apache.spark.sql.streaming.StreamingQueryListener$QueryIdleEvent"

#: Event types recognised but not needed for forensics.
IGNORED = frozenset(
    {
        "SparkListenerTaskGettingResult",
        "SparkListenerBlockUpdated",
        "SparkListenerUnpersistRDD",
        "SparkListenerMiscellaneousProcessAdded",
        "org.apache.spark.sql.execution.ui.SparkListenerEffectiveSQLConf",
        "org.apache.spark.sql.execution.ui.PostQueryExecutionForKubernetes",
        "org.apache.spark.sql.execution.ui.SparkListenerSQLExecutionStartEnhanced",
        STREAM_IDLE,
        SQL_AQE_METRICS,
    }
)

#: Keys known per event type; anything else is recorded in diagnostics.unknown_fields.
KNOWN_KEYS: dict[str, frozenset[str]] = {
    "SparkListenerTaskEnd": frozenset(
        {
            "Event",
            "Stage ID",
            "Stage Attempt ID",
            "Task Type",
            "Task End Reason",
            "Task Info",
            "Task Executor Metrics",
            "Task Metrics",
        }
    ),
    "SparkListenerExecutorRemoved": frozenset({"Event", "Timestamp", "Executor ID", "Removed Reason"}),
    "SparkListenerExecutorAdded": frozenset({"Event", "Timestamp", "Executor ID", "Executor Info"}),
    "SparkListenerJobEnd": frozenset({"Event", "Job ID", "Completion Time", "Job Result"}),
    "SparkListenerStageCompleted": frozenset({"Event", "Stage Info"}),
}

_TASK_REASONS_FAILED = {
    "ExceptionFailure",
    "FetchFailed",
    "ExecutorLostFailure",
    "TaskResultLost",
    "TaskCommitDenied",
    "UnknownReason",
}
_SYSTEM_PROPERTY_KEYS = (
    "java.version",
    "java.vendor",
    "java.vm.name",
    "java.runtime.version",
    "os.name",
    "os.arch",
    "os.version",
    "user.timezone",
    "file.encoding",
    "scala.version",
)
_PY_PROPS = ("spark.pyspark.python", "spark.pyspark.driver.python", "spark.executorEnv.PYSPARK_PYTHON")


@dataclass
class _Reservoir:
    cap: int
    rng: random.Random
    count: int = 0
    total: float = 0.0
    minimum: float = float("inf")
    maximum: float = float("-inf")
    sample: list[float] = field(default_factory=list)

    def add(self, v: float) -> None:
        self.count += 1
        self.total += v
        if v < self.minimum:
            self.minimum = v
        if v > self.maximum:
            self.maximum = v
        if len(self.sample) < self.cap:
            self.sample.append(v)
        else:
            j = self.rng.randrange(self.count)
            if j < self.cap:
                self.sample[j] = v

    def dist(self) -> Distribution:
        if not self.count:
            return Distribution()
        return Distribution.from_values(
            self.sample,
            count=self.count,
            total=self.total,
            minimum=self.minimum,
            maximum=self.maximum,
            sampled=self.count > len(self.sample),
        )


_DISTS = (
    "duration",
    "input_dist",
    "shuffle_read_dist",
    "shuffle_write_dist",
    "result_size",
    "peak_execution_memory",
    "records_dist",
)


_INT_COUNTERS = frozenset(
    {"tasks_ended", "tasks_started", "tasks_failed", "succeeded", "speculative_succeeded", "failed", "killed"}
)


class _Snap:
    __slots__ = (
        "cpu_time_ns",
        "deserialize_time_ms",
        "disk_spilled_bytes",
        "executor_metrics",
        "gc_time_ms",
        "input_bytes",
        "input_records",
        "memory_spilled_bytes",
        "output_bytes",
        "peak_execution_memory_bytes",
        "result_size_bytes",
        "run_time_ms",
        "shuffle_fetch_wait_ms",
        "shuffle_read_bytes",
        "shuffle_read_records",
        "shuffle_write_bytes",
    )

    cpu_time_ns: float | None
    deserialize_time_ms: float | None
    disk_spilled_bytes: float | None
    gc_time_ms: float | None
    input_bytes: float | None
    input_records: float | None
    memory_spilled_bytes: float | None
    output_bytes: float | None
    peak_execution_memory_bytes: float | None
    result_size_bytes: float | None
    run_time_ms: float | None
    shuffle_fetch_wait_ms: float | None
    shuffle_read_bytes: float | None
    shuffle_read_records: float | None
    shuffle_write_bytes: float | None
    executor_metrics: dict[str, float]

    def __init__(self) -> None:
        for name in self.__slots__:
            setattr(self, name, None)
        self.executor_metrics = {}

    def model(self) -> TaskMetricsSnapshot:
        return TaskMetricsSnapshot(**{n: getattr(self, n) for n in self.__slots__})


class _StageAcc:
    """Hot per-stage counters live here as plain floats; they are copied onto the model once, at the end
    (attribute assignment on Pydantic models costs several microseconds per call)."""

    __slots__ = ("c", "dists", "seq", "slow", "slow_cap")

    def __init__(self, cap: int, slow_cap: int, seed: int) -> None:
        rng = random.Random(seed)
        self.c: defaultdict[str, float] = defaultdict(float)
        self.dists = {d: _Reservoir(cap, rng) for d in _DISTS}
        self.slow: list[tuple[float, int, SlowTask]] = []
        self.slow_cap = slow_cap
        self.seq = 0

    def add_slow(self, task: SlowTask) -> None:
        self.seq += 1
        item = (task.duration_ms, -self.seq, task)
        if len(self.slow) < self.slow_cap:
            heapq.heappush(self.slow, item)
        elif item[0] > self.slow[0][0]:
            heapq.heapreplace(self.slow, item)


def _int(v: Any, default: int | None = None) -> int | None:
    if v is None:
        return default
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


@dataclass
class ParserOptions:
    limits: Limits = field(default_factory=Limits)
    redactor: Redactor = field(default_factory=Redactor)
    focus_task_ids: frozenset[int] = frozenset()
    task_index: TaskIndex | None = None
    event_filter: frozenset[str] | None = None  # process only these event types (plus application/environment)
    deadline: Callable[[], bool] | None = None  # returns True when the time budget is spent


_ALWAYS = frozenset(
    {
        "SparkListenerLogStart",
        "SparkListenerApplicationStart",
        "SparkListenerApplicationEnd",
        "SparkListenerEnvironmentUpdate",
        "SparkListenerResourceProfileAdded",
    }
)


class ForensicEventLogParser:
    def __init__(self, options: ParserOptions | None = None) -> None:
        self.opt = options or ParserOptions()
        self.limits = self.opt.limits
        self.redactor = self.opt.redactor

    # ------------------------------------------------------------------ main loop
    def parse(self, lines: Iterable[bytes], diagnostics: ParseDiagnostics | None = None) -> ExecutionModel:
        diag = diagnostics or ParseDiagnostics()
        self._exc: defaultdict[str, defaultdict[str, float]] = defaultdict(lambda: defaultdict(float))
        lim = self.limits
        model = ExecutionModel(diagnostics=diag)
        app = model.app
        caps: set[str] = set()
        stages: dict[tuple[int, int], StageAttempt] = {}
        accs: dict[tuple[int, int], _StageAcc] = {}
        jobs: dict[int, Job] = {}
        stage_jobs: dict[int, list[int]] = {}
        executors: dict[str, Executor] = {}
        running: dict[str, set[int]] = {}
        sql: dict[int, SQLExecution] = {}
        accum_targets: dict[int, list[tuple[SQLOperator, str]]] = {}
        streams: dict[str, StreamingQuery] = {}
        failures: list[TaskAttempt] = []
        kept_kills = 0
        last_ts: int | None = None
        filt = self.opt.event_filter
        deadline = self.opt.deadline

        def executor(exid: str) -> Executor:
            ex = executors.get(exid)
            if ex is None:
                ex = executors[exid] = Executor(executor_id=exid)
            return ex

        def stage_for(info: dict[str, Any]) -> StageAttempt:
            key = (_int(info.get("Stage ID"), -1) or 0, _int(info.get("Stage Attempt ID"), 0) or 0)
            st = stages.get(key)
            if st is None:
                st = stages[key] = StageAttempt(stage_id=key[0], attempt=key[1])
            st.name = str(info.get("Stage Name", st.name))[:300]
            st.num_tasks = _int(info.get("Number of Tasks"), st.num_tasks) or 0
            if info.get("Details"):
                st.details = self.redactor.redact_text(str(info["Details"])[:1500])
            if info.get("Parent IDs") is not None:
                st.parent_ids = [int(x) for x in info.get("Parent IDs") or []]
            if info.get("RDD Info"):
                st.rdd_names = [str(r.get("Name", ""))[:120] for r in info["RDD Info"][:20] if isinstance(r, dict)]
            if info.get("Submission Time") is not None:
                st.submission_ms = _int(info["Submission Time"])
            if info.get("Completion Time") is not None:
                st.completion_ms = _int(info["Completion Time"])
            return st

        def acc_for(key: tuple[int, int]) -> _StageAcc:
            acc = accs.get(key)
            if acc is None:
                acc = accs[key] = _StageAcc(
                    lim.max_task_samples_per_stage, lim.max_slow_tasks_per_stage, key[0] * 1000 + key[1]
                )
            return acc

        def note_time(ts: Any) -> None:
            nonlocal last_ts
            t = _int(ts)
            if t is None or t <= 0:
                return
            if diag.first_event_ms is None or t < diag.first_event_ms:
                diag.first_event_ms = t
            if diag.last_event_ms is None or t > diag.last_event_ms:
                diag.last_event_ms = t
            if last_ts is not None and t + 1000 < last_ts:
                diag.out_of_order_events += 1
            last_ts = t

        for raw in lines:
            if lim.max_events is not None and diag.events_parsed >= lim.max_events:
                diag.limit_reached = f"stopped after {lim.max_events} events (limits.max_events)"
                break
            if deadline is not None and diag.events_parsed % 2000 == 0 and deadline():
                diag.limit_reached = "stopped: investigation time budget spent (limits.investigation_timeout_s)"
                break
            try:
                event = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                diag.malformed_lines += 1
                if len(diag.malformed_examples) < 5:
                    diag.malformed_examples.append(
                        self.redactor.redact_text(raw[:120].decode("utf-8", errors="replace"))
                    )
                continue
            if not isinstance(event, dict):
                diag.malformed_lines += 1
                continue
            diag.events_parsed += 1
            kind = str(event.get("Event", ""))
            if filt is not None and kind not in filt and kind not in _ALWAYS:
                continue
            known = KNOWN_KEYS.get(kind)
            if known is not None:
                extra = event.keys() - known
                if extra:
                    seen = diag.unknown_fields.setdefault(kind, [])
                    for k in extra:
                        if k not in seen and len(seen) < 20:
                            seen.append(k)
            try:
                if kind == "SparkListenerTaskEnd":
                    caps.add("task-metrics")
                    kept_kills = self._task_end(
                        event, stages, acc_for, executor, running, failures, kept_kills, diag, note_time
                    )
                elif kind == "SparkListenerTaskStart":
                    info = event.get("Task Info") or {}
                    exid = str(info.get("Executor ID"))
                    ex = executor(exid)
                    self._exc[exid]["tasks_started"] += 1
                    if ex.host is None and info.get("Host"):
                        ex.host = str(info["Host"])
                    run = running.setdefault(exid, set())
                    if len(run) < 100_000:
                        run.add(_int(info.get("Task ID"), -1) or -1)
                    key = (_int(event.get("Stage ID"), -1) or 0, _int(event.get("Stage Attempt ID"), 0) or 0)
                    st = stages.get(key)
                    launch = _int(info.get("Launch Time"))
                    note_time(launch)
                    if st is not None:
                        if launch is not None and (st.first_launch_ms is None or launch < st.first_launch_ms):
                            st.first_launch_ms = launch
                        if info.get("Speculative"):
                            st.speculative_launched += 1
                elif kind == "SparkListenerStageSubmitted":
                    st = stage_for(event.get("Stage Info") or {})
                    st.status = "ACTIVE"
                    note_time(st.submission_ms)
                    props = event.get("Properties") or {}
                    if props.get("spark.sql.execution.id") is not None:
                        st.sql_execution_id = _int(props["spark.sql.execution.id"])
                elif kind == "SparkListenerStageCompleted":
                    info = event.get("Stage Info") or {}
                    st = stage_for(info)
                    note_time(st.completion_ms)
                    reason = info.get("Failure Reason")
                    st.failure_reason = self._bounded_text(str(reason)) if reason else None
                    st.status = "FAILED" if reason else "COMPLETE"
                    for a in info.get("Accumulables") or []:
                        aid = _int(a.get("ID"))
                        v = num(a.get("Value"))
                        if aid is None or v is None:
                            continue
                        name = str(a.get("Name") or "")
                        if name and not name.startswith("internal."):
                            if len(st.accumulables) < 200:
                                st.accumulables[name[:80]] = v
                        for op, mname in accum_targets.get(aid, ()):
                            op.metrics[mname] = v
                elif kind == "SparkListenerJobStart":
                    jid = _int(event.get("Job ID"), -1) or 0
                    props = event.get("Properties") or {}
                    job = Job(
                        job_id=jid,
                        submission_ms=_int(event.get("Submission Time")),
                        stage_ids=[int(s) for s in event.get("Stage IDs") or []],
                        description=self.redactor.redact_text(
                            str(props.get("spark.job.description") or props.get("callSite.short") or "")[:300]
                        ),
                        job_group=props.get("spark.jobGroup.id"),
                    )
                    note_time(job.submission_ms)
                    if props.get("spark.sql.execution.id") is not None:
                        job.sql_execution_id = _int(props["spark.sql.execution.id"])
                    jobs[jid] = job
                    for sid in job.stage_ids:
                        stage_jobs.setdefault(sid, []).append(jid)
                    for info in event.get("Stage Infos") or []:
                        key = (_int(info.get("Stage ID"), -1) or 0, _int(info.get("Stage Attempt ID"), 0) or 0)
                        if key not in stages:
                            stage_for(info).status = "PENDING"
                elif kind == "SparkListenerJobEnd":
                    jid = _int(event.get("Job ID"), -1) or 0
                    job = jobs.setdefault(jid, Job(job_id=jid))
                    job.completion_ms = _int(event.get("Completion Time"))
                    note_time(job.completion_ms)
                    result = event.get("Job Result") or {}
                    job.result = "SUCCEEDED" if result.get("Result") == "JobSucceeded" else "FAILED"
                    exc = result.get("Exception") or {}
                    if exc:
                        job.failure = self._bounded_text(str(exc.get("Message", "")))
                elif kind == "SparkListenerExecutorAdded":
                    exid = str(event.get("Executor ID"))
                    info = event.get("Executor Info") or {}
                    ex = executor(exid)
                    ex.host = str(info.get("Host") or ex.host or "") or None
                    ex.cores = _int(info.get("Total Cores"), ex.cores)
                    ex.added_ms = _int(event.get("Timestamp"))
                    note_time(ex.added_ms)
                    ex.resource_profile_id = _int(info.get("Resource Profile Id"))
                    ex.request_ms = _int(info.get("Request Time"))
                    ex.registration_ms = _int(info.get("Registration Time"))
                    urls = info.get("Log Urls") or {}
                    if isinstance(urls, dict):
                        ex.log_urls = {
                            str(k): self.redactor.redact_text(str(v))[:300] for k, v in list(urls.items())[:6]
                        }
                    caps.add("executor-lifecycle")
                elif kind == "SparkListenerExecutorRemoved":
                    exid = str(event.get("Executor ID"))
                    ex = executor(exid)
                    ex.removed_ms = _int(event.get("Timestamp"))
                    note_time(ex.removed_ms)
                    ex.removed_reason = self._bounded_text(str(event.get("Removed Reason", "")), 2000)
                    ex.tasks_running_at_removal = len(running.get(exid, ()))
                    caps.add("executor-lifecycle")
                elif kind == "SparkListenerBlockManagerAdded":
                    bm = event.get("Block Manager ID") or {}
                    ex = executor(str(bm.get("Executor ID")))
                    if ex.host is None and bm.get("Host"):
                        ex.host = str(bm["Host"])
                    ex.max_storage_memory = num(event.get("Maximum Memory"))
                    if ex.is_driver and ex.added_ms is None:
                        ex.added_ms = _int(event.get("Timestamp"))
                elif kind == "SparkListenerBlockManagerRemoved":
                    bm = event.get("Block Manager ID") or {}
                    executor(str(bm.get("Executor ID"))).block_manager_removed_ms = _int(event.get("Timestamp"))
                elif kind in ("SparkListenerStageExecutorMetrics", "SparkListenerExecutorMetricsUpdate"):
                    caps.add("executor-peak-metrics")
                    exid = str(event.get("Executor ID"))
                    ex = executor(exid)
                    metrics = event.get("Executor Metrics") or {}
                    if kind == "SparkListenerExecutorMetricsUpdate":
                        updates = event.get("Executor Metrics Updated") or []
                        metrics = {}
                        for upd in updates if isinstance(updates, list) else []:
                            metrics.update(upd.get("Executor Metrics") or {})
                    self._merge_peaks(ex.peak_metrics, metrics)
                    key = (_int(event.get("Stage ID"), -1) or 0, _int(event.get("Stage Attempt ID"), 0) or 0)
                    st = stages.get(key)
                    if st is not None:
                        self._merge_peaks(st.executor_peaks, metrics)
                elif kind in (
                    "SparkListenerExecutorExcluded",
                    "SparkListenerExecutorBlacklisted",
                    "SparkListenerExecutorUnexcluded",
                    "SparkListenerExecutorUnblacklisted",
                    "SparkListenerExecutorExcludedForStage",
                    "SparkListenerExecutorBlacklistedForStage",
                ):
                    caps.add("exclusions")
                    ex = executor(str(event.get("executorId")))
                    stage = None
                    if event.get("stageId") is not None:
                        stage = f"{event.get('stageId')}.{event.get('stageAttemptId', 0)}"
                    ex.excluded.append(
                        ExclusionEvent(
                            time_ms=_int(event.get("time")),
                            scope="executor-for-stage" if stage else "executor",
                            target=ex.executor_id,
                            task_failures=_int(event.get("taskFailures")),
                            stage=stage,
                            lifted="Un" in kind,
                        )
                    )
                elif kind in (
                    "SparkListenerNodeExcluded",
                    "SparkListenerNodeBlacklisted",
                    "SparkListenerNodeUnexcluded",
                    "SparkListenerNodeUnblacklisted",
                    "SparkListenerNodeExcludedForStage",
                    "SparkListenerNodeBlacklistedForStage",
                ):
                    caps.add("exclusions")
                    if len(model.node_exclusions) < 1000:
                        model.node_exclusions.append(
                            ExclusionEvent(
                                time_ms=_int(event.get("time")),
                                scope="node-for-stage" if "Stage" in kind else "node",
                                target=self.redactor.redact_text(str(event.get("hostId", ""))),
                                task_failures=_int(event.get("executorFailures") or event.get("taskFailures")),
                                stage=f"{event.get('stageId')}.{event.get('stageAttemptId', 0)}"
                                if event.get("stageId") is not None
                                else None,
                                lifted="Un" in kind,
                            )
                        )
                elif kind in ("SparkListenerUnschedulableTaskSetAdded", "SparkListenerUnschedulableTaskSetRemoved"):
                    caps.add("unschedulable")
                    if len(model.unschedulable) < 1000:
                        model.unschedulable.append(
                            UnschedulableEvent(
                                time_ms=diag.last_event_ms,
                                stage_id=_int(event.get("stageId")),
                                stage_attempt=_int(event.get("stageAttemptId")),
                                removed=kind.endswith("Removed"),
                            )
                        )
                elif kind == "SparkListenerSpeculativeTaskSubmitted":
                    caps.add("speculation")
                elif kind == "SparkListenerEnvironmentUpdate":
                    caps.add("environment")
                    self._environment(event, model.environment, app)
                elif kind == "SparkListenerResourceProfileAdded":
                    pid = _int(event.get("Resource Profile Id"), 0) or 0
                    model.environment.resource_profiles[pid] = {
                        "executor": {
                            str(k): num((v or {}).get("Amount"))
                            for k, v in (event.get("Executor Resource Requests") or {}).items()
                        },
                        "task": {
                            str(k): num((v or {}).get("Amount"))
                            for k, v in (event.get("Task Resource Requests") or {}).items()
                        },
                    }
                elif kind == "SparkListenerLogStart":
                    app.spark_version = event.get("Spark Version")
                elif kind == "SparkListenerApplicationStart":
                    app.app_name = str(event.get("App Name", ""))
                    app.app_id = event.get("App ID")
                    app.attempt_id = event.get("App Attempt ID")
                    app.start_ms = _int(event.get("Timestamp"))
                    app.user = self.redactor.redact_text(str(event.get("User", ""))) or None
                    note_time(app.start_ms)
                    logs = event.get("Driver Logs") or {}
                    if isinstance(logs, dict):
                        app.driver_log_urls = {str(k): self.redactor.redact_text(str(v))[:300] for k, v in logs.items()}
                elif kind == "SparkListenerApplicationEnd":
                    app.end_ms = _int(event.get("Timestamp"))
                    app.ended = True
                    note_time(app.end_ms)
                elif kind == SQL_START:
                    caps.add("sql-executions")
                    eid = _int(event.get("executionId"), -1) or 0
                    ex_sql = SQLExecution(
                        execution_id=eid,
                        root_execution_id=_int(event.get("rootExecutionId")),
                        description=self.redactor.redact_sql(str(event.get("description", ""))[:1000]),
                        details=self.redactor.redact_text(str(event.get("details", ""))[:1000]),
                        start_ms=_int(event.get("time")),
                        physical_plan_text=self.redactor.redact_sql(
                            str(event.get("physicalPlanDescription", ""))[:8000]
                        ),
                        modified_configs=self.redactor.redact_config(
                            {str(k): str(v) for k, v in (event.get("modifiedConfigs") or {}).items()}
                        ),
                    )
                    note_time(ex_sql.start_ms)
                    sql[eid] = ex_sql
                    if event.get("sparkPlanInfo") and len(sql) <= lim.max_sql_plans:
                        ex_sql.operators = self._operators(event["sparkPlanInfo"], accum_targets)
                        ex_sql.plan_fingerprint = _fingerprint(ex_sql.operators)
                        caps.add("sql-plans")
                elif kind == SQL_AQE_UPDATE:
                    eid = _int(event.get("executionId"), -1) or 0
                    upd = sql.get(eid)
                    if upd is not None:
                        upd.aqe_updates += 1
                        if event.get("sparkPlanInfo") and upd.operators:
                            upd.final_operators = self._operators(event["sparkPlanInfo"], accum_targets)
                            upd.final_plan_fingerprint = _fingerprint(upd.final_operators)
                            caps.add("aqe-plans")
                elif kind == SQL_END:
                    eid = _int(event.get("executionId"), -1) or 0
                    ex_sql = sql.setdefault(eid, SQLExecution(execution_id=eid))
                    ex_sql.end_ms = _int(event.get("time"))
                    note_time(ex_sql.end_ms)
                    if event.get("errorMessage"):
                        ex_sql.error_message = self._bounded_text(str(event["errorMessage"]))
                elif kind == SQL_DRIVER_ACCUM:
                    for pair in event.get("accumUpdates") or []:
                        if isinstance(pair, list | tuple) and len(pair) == 2:
                            aid, v = _int(pair[0]), num(pair[1])
                            if aid is None or v is None:
                                continue
                            for op, mname in accum_targets.get(aid, ()):
                                op.metrics[mname] = v
                elif kind == STREAM_STARTED:
                    caps.add("streaming")
                    q = streams.setdefault(str(event.get("id")), StreamingQuery(query_id=str(event.get("id"))))
                    run_id = str(event.get("runId", ""))
                    if run_id and run_id not in q.run_ids:
                        q.run_ids.append(run_id)
                    q.name = event.get("name") or q.name
                    started = parse_iso_ms(str(event.get("timestamp", ""))) if event.get("timestamp") else None
                    if started is not None:
                        q.started_ms.append(started)
                elif kind == STREAM_PROGRESS:
                    caps.add("streaming-progress")
                    prog = parse_progress(event.get("progress") or {}, self.redactor)
                    if prog is not None:
                        q = streams.setdefault(prog.query_id, StreamingQuery(query_id=prog.query_id))
                        if prog.run_id and prog.run_id not in q.run_ids:
                            q.run_ids.append(prog.run_id)
                        q.name = q.name or prog.name
                        q.progress.append(prog)
                        if len(q.progress) > lim.max_streaming_progress:
                            q.progress.pop(0)
                            q.progress_dropped += 1
                elif kind == STREAM_TERMINATED:
                    caps.add("streaming")
                    q = streams.setdefault(str(event.get("id")), StreamingQuery(query_id=str(event.get("id"))))
                    q.terminated_ms = diag.last_event_ms
                    if event.get("exception"):
                        q.exception = self._bounded_text(str(event["exception"]))
                    q.error_class = event.get("errorClassOnException")
                elif kind in IGNORED:
                    pass
                else:
                    diag.unknown_events[kind] = diag.unknown_events.get(kind, 0) + 1
                    samples = diag.unknown_event_samples
                    if (
                        kind not in samples
                        and len(samples) < 50
                        and diag.unknown_events[kind] <= lim.max_unknown_event_samples
                    ):
                        text = json.dumps(event, default=str)
                        if len(text) <= 20000:
                            samples[kind] = self.redactor.redact_any(event)
            except (TypeError, ValueError, KeyError, AttributeError) as exc:
                diag.malformed_lines += 1
                if len(diag.malformed_examples) < 5:
                    diag.malformed_examples.append(f"{kind}: {type(exc).__name__}: {exc}"[:200])

        # ------------------------------------------------------------------ finish
        for key, st in stages.items():
            acc = accs.get(key)
            if acc is not None:
                for name, value in acc.c.items():
                    setattr(st, name, (int(value) if name in _INT_COUNTERS else value) + getattr(st, name))
                for d in _DISTS:
                    setattr(st, d, acc.dists[d].dist())
                st.slowest = [t for _, _, t in sorted(acc.slow, key=lambda x: (-x[0], x[1]))]
            st.job_ids = stage_jobs.get(st.stage_id, [])
            if st.sql_execution_id is None:
                for jid in st.job_ids:
                    j = jobs.get(jid)
                    if j is not None and j.sql_execution_id is not None:
                        st.sql_execution_id = j.sql_execution_id
                        break
            if st.status == "PENDING":
                st.status = "SKIPPED"
        for exid, counts in self._exc.items():
            target = executors.get(exid)
            if target is None:
                continue
            for name, value in counts.items():
                setattr(target, name, (int(value) if name in _INT_COUNTERS else value) + getattr(target, name))
        for ex in executors.values():
            if ex.removed_ms is None:
                ex.tasks_running_at_removal = 0
        model.stages = sorted(stages.values(), key=lambda s: (s.stage_id, s.attempt))
        model.jobs = sorted(jobs.values(), key=lambda j: j.job_id)
        model.executors = sorted(executors.values(), key=lambda e: (not e.is_driver, _sort_key(e.executor_id)))
        for eid, ex_sql in sql.items():
            ex_sql.job_ids = [j.job_id for j in model.jobs if j.sql_execution_id == eid]
        model.sql = sorted(sql.values(), key=lambda e: e.execution_id)
        model.streaming = list(streams.values())
        model.task_failures = sorted(failures, key=lambda t: (t.finish_ms or 0, t.task_id))
        if self.opt.task_index is not None:
            self.opt.task_index.flush()
            caps.add("task-index")
        diag.in_progress = diag.in_progress or not app.ended
        app.in_progress = diag.in_progress
        if app.spark_version:
            diag.notes.append(f"Spark version {app.spark_version}")
        model.capabilities = sorted(caps)
        return model

    # ------------------------------------------------------------------ helpers
    def _bounded_text(self, text: str, limit: int | None = None) -> str:
        cap = limit or self.limits.max_stack_trace_chars
        if len(text) > cap:
            text = text[:cap] + f"\n... [truncated {len(text) - cap} characters]"
        return self.redactor.redact_text(text)

    @staticmethod
    def _merge_peaks(target: dict[str, float], metrics: dict[str, Any]) -> None:
        for k, v in metrics.items():
            n = num(v)
            if n is not None and n > target.get(k, float("-inf")):
                target[k] = n

    def _environment(self, event: dict[str, Any], env: EnvironmentInfo, app: ApplicationInfo) -> None:
        def as_dict(value: Any) -> dict[str, str]:
            if isinstance(value, dict):
                return {str(k): str(v) for k, v in value.items()}
            if isinstance(value, list):
                return {str(p[0]): str(p[1]) for p in value if isinstance(p, list | tuple) and len(p) == 2}
            return {}

        spark = as_dict(event.get("Spark Properties"))
        env.spark_properties = self.redactor.redact_config(spark)
        hadoop = as_dict(event.get("Hadoop Properties"))
        keep = {
            k: v for k, v in hadoop.items() if k.startswith(("fs.s3a.", "fs.azure", "fs.gs.", "yarn.", "dfs.client"))
        }
        env.hadoop_properties = self.redactor.redact_config(dict(list(keep.items())[:400]))
        system = as_dict(event.get("System Properties"))
        env.system_properties = self.redactor.redact_config(
            {k: system[k] for k in _SYSTEM_PROPERTY_KEYS if k in system}
        )
        env.jvm = as_dict(event.get("JVM Information"))
        pairs: list[tuple[str, str]] = []
        for entry in event.get("Classpath Entries") or []:
            if isinstance(entry, list | tuple) and entry:
                pairs.append((str(entry[0]), str(entry[1]) if len(entry) > 1 else ""))
            elif isinstance(entry, str):
                pairs.append((entry, ""))
        env.classpath_origins = jar_origins(pairs)
        env.classpath_jars = sorted(env.classpath_origins)
        py = {k: env.spark_properties[k] for k in _PY_PROPS if k in env.spark_properties}
        if py:
            env.python.update(py)
        app.master = env.spark_properties.get("spark.master")
        app.deploy_mode = env.spark_properties.get("spark.submit.deployMode")

    def _operators(
        self, info: dict[str, Any], accum_targets: dict[int, list[tuple[SQLOperator, str]]]
    ) -> list[SQLOperator]:
        out: list[SQLOperator] = []
        stack: list[tuple[dict[str, Any], int]] = [(info, 0)]
        cap = self.limits.max_sql_operators
        while stack and len(out) < cap:
            node, depth = stack.pop()
            name = str(node.get("nodeName", "?"))[:100]
            desc = self.redactor.redact_sql(str(node.get("simpleString", ""))[:160]) if node.get("simpleString") else ""
            op = SQLOperator(node_id=len(out), name=name, depth=depth, desc=desc)
            for m in node.get("metrics") or []:
                aid = _int(m.get("accumulatorId"))
                if aid is None:
                    continue
                mname = str(m.get("name", ""))[:80]
                targets = accum_targets.setdefault(aid, [])
                if len(targets) < 4:
                    targets.append((op, mname))
            out.append(op)
            for child in reversed(node.get("children") or []):
                if isinstance(child, dict):
                    stack.append((child, depth + 1))
        return out

    def _task_end(
        self,
        e: dict[str, Any],
        stages: dict[tuple[int, int], StageAttempt],
        acc_for: Callable[[tuple[int, int]], _StageAcc],
        executor: Callable[[str], Executor],
        running: dict[str, set[int]],
        failures: list[TaskAttempt],
        kept_kills: int,
        diag: ParseDiagnostics,
        note_time: Callable[[Any], None],
    ) -> int:
        lim = self.limits
        key = (_int(e.get("Stage ID"), -1) or 0, _int(e.get("Stage Attempt ID"), 0) or 0)
        st = stages.get(key)
        if st is None:
            st = stages[key] = StageAttempt(stage_id=key[0], attempt=key[1], status="ACTIVE")
        acc = acc_for(key)
        c = acc.c
        info = e.get("Task Info") or {}
        end = e.get("Task End Reason") or {}
        reason = str(end.get("Reason", "Success"))
        task_id = _int(info.get("Task ID"), -1) or 0
        exid = str(info.get("Executor ID"))
        host = info.get("Host")
        launch = _int(info.get("Launch Time"))
        finish = _int(info.get("Finish Time"))
        note_time(finish)
        speculative = bool(info.get("Speculative"))
        index = _int(info.get("Index"))
        if reason == "Success" and not info.get("Failed") and not info.get("Killed"):
            status = "SUCCESS"
        elif reason == "TaskKilled" or info.get("Killed"):
            status = "KILLED"
        elif reason == "Resubmitted":
            status = "RESUBMITTED"
        else:
            status = "FAILED"
        duration = float(finish - launch) if launch is not None and finish else None
        ex = executor(exid)
        xc = self._exc[exid]
        xc["tasks_ended"] += 1
        if host and ex.host is None:
            ex.host = str(host)
        run = running.get(exid)
        if run is not None:
            run.discard(task_id)
        c["tasks_ended"] += 1
        if len(st.tasks_by_executor) < lim.max_executors_tracked_per_stage or exid in st.tasks_by_executor:
            st.tasks_by_executor[exid] = st.tasks_by_executor.get(exid, 0) + 1
        loc = info.get("Locality")
        if loc:
            st.locality[str(loc)] = st.locality.get(str(loc), 0) + 1

        m = e.get("Task Metrics") or {}
        snap = self._metrics(m, e.get("Task Executor Metrics") or {})
        if snap.run_time_ms:
            c["run_time_ms"] += snap.run_time_ms
            xc["run_time_ms"] += snap.run_time_ms
        if snap.cpu_time_ns:
            c["cpu_time_ns"] += snap.cpu_time_ns
        if snap.gc_time_ms:
            c["gc_time_ms"] += snap.gc_time_ms
            xc["gc_time_ms"] += snap.gc_time_ms
        if snap.deserialize_time_ms:
            c["deserialize_time_ms"] += snap.deserialize_time_ms
        c["memory_spilled_bytes"] += snap.memory_spilled_bytes or 0
        c["disk_spilled_bytes"] += snap.disk_spilled_bytes or 0
        c["input_bytes"] += snap.input_bytes or 0
        c["input_records"] += snap.input_records or 0
        c["output_bytes"] += snap.output_bytes or 0
        c["shuffle_read_bytes"] += snap.shuffle_read_bytes or 0
        c["shuffle_read_records"] += snap.shuffle_read_records or 0
        c["shuffle_fetch_wait_ms"] += snap.shuffle_fetch_wait_ms or 0
        c["shuffle_write_bytes"] += snap.shuffle_write_bytes or 0
        sr = m.get("Shuffle Read Metrics") or {}
        c["shuffle_remote_read_bytes"] += num(sr.get("Remote Bytes Read")) or 0
        sw = m.get("Shuffle Write Metrics") or {}
        c["shuffle_write_records"] += num(sw.get("Shuffle Records Written")) or 0
        c["shuffle_write_time_ns"] += num(sw.get("Shuffle Write Time")) or 0
        out = m.get("Output Metrics") or {}
        c["output_records"] += num(out.get("Records Written")) or 0
        if snap.executor_metrics:
            self._merge_peaks(ex.peak_metrics, snap.executor_metrics)
            self._merge_peaks(st.executor_peaks, snap.executor_metrics)

        if status == "SUCCESS":
            c["succeeded"] += 1
            if speculative:
                c["speculative_succeeded"] += 1
            if duration is not None:
                acc.dists["duration"].add(duration)
                acc.add_slow(
                    SlowTask(
                        task_id=task_id,
                        index=index,
                        executor_id=exid,
                        host=str(host) if host else None,
                        duration_ms=duration,
                        launch_ms=launch,
                        input_bytes=snap.input_bytes,
                        shuffle_read_bytes=snap.shuffle_read_bytes,
                        records=(snap.input_records or 0) + (snap.shuffle_read_records or 0),
                        gc_time_ms=snap.gc_time_ms,
                        speculative=speculative,
                    )
                )
            if snap.input_bytes is not None:
                acc.dists["input_dist"].add(snap.input_bytes)
            if snap.shuffle_read_bytes is not None:
                acc.dists["shuffle_read_dist"].add(snap.shuffle_read_bytes)
            if snap.shuffle_write_bytes is not None:
                acc.dists["shuffle_write_dist"].add(snap.shuffle_write_bytes)
            if snap.result_size_bytes is not None:
                acc.dists["result_size"].add(snap.result_size_bytes)
            if snap.peak_execution_memory_bytes is not None:
                acc.dists["peak_execution_memory"].add(snap.peak_execution_memory_bytes)
            if snap.input_records is not None or snap.shuffle_read_records is not None:
                acc.dists["records_dist"].add((snap.input_records or 0) + (snap.shuffle_read_records or 0))
        elif status in ("FAILED", "KILLED"):
            if duration is not None:
                c["failed_task_time_ms"] += duration
            if status == "FAILED":
                c["failed"] += 1
                xc["tasks_failed"] += 1
                st.failure_reasons[reason] = st.failure_reasons.get(reason, 0) + 1
                ex.failure_reasons[reason] = ex.failure_reasons.get(reason, 0) + 1
                if index is not None and (
                    len(st.failed_partitions) < lim.max_partitions_tracked or index in st.failed_partitions
                ):
                    st.failed_partitions[index] = st.failed_partitions.get(index, 0) + 1
                if (
                    len(st.failures_by_executor) < lim.max_executors_tracked_per_stage
                    or exid in st.failures_by_executor
                ):
                    st.failures_by_executor[exid] = st.failures_by_executor.get(exid, 0) + 1
                cls = end.get("Class Name")
                if cls:
                    st.exception_classes[str(cls)] = st.exception_classes.get(str(cls), 0) + 1
            else:
                c["killed"] += 1

        focus = task_id in self.opt.focus_task_ids
        keep = status == "FAILED" or focus
        if status == "KILLED" and kept_kills < max(1, lim.max_task_failures // 5):
            keep = True
        if keep:
            if len(failures) < lim.max_task_failures or focus:
                failures.append(self._attempt(e, key, info, end, reason, status, exid, snap, speculative))
                if status == "KILLED":
                    kept_kills += 1
            else:
                diag.task_failures_dropped += 1
        if self.opt.task_index is not None:
            self.opt.task_index.add(
                {
                    "task_id": task_id,
                    "stage_id": key[0],
                    "stage_attempt": key[1],
                    "idx": index,
                    "attempt": _int(info.get("Attempt"), 0),
                    "executor_id": exid,
                    "host": self.redactor.redact_text(str(host)) if host else None,
                    "launch_ms": launch,
                    "finish_ms": finish,
                    "duration_ms": duration,
                    "status": status,
                    "reason": reason,
                    "exception_class": end.get("Class Name"),
                    "speculative": int(speculative),
                    "locality": loc,
                    "gc_ms": snap.gc_time_ms,
                    "input_bytes": snap.input_bytes,
                    "shuffle_read_bytes": snap.shuffle_read_bytes,
                    "shuffle_write_bytes": snap.shuffle_write_bytes,
                    "spill_bytes": (snap.memory_spilled_bytes or 0) + (snap.disk_spilled_bytes or 0),
                    "peak_exec_mem": snap.peak_execution_memory_bytes,
                    "result_bytes": snap.result_size_bytes,
                }
            )
        return kept_kills

    @staticmethod
    def _metrics(m: dict[str, Any], exec_metrics: dict[str, Any]) -> _Snap:
        snap = _Snap()
        if m:
            snap.run_time_ms = num(m.get("Executor Run Time"))
            snap.cpu_time_ns = num(m.get("Executor CPU Time"))
            snap.gc_time_ms = num(m.get("JVM GC Time"))
            snap.deserialize_time_ms = num(m.get("Executor Deserialize Time"))
            snap.result_size_bytes = num(m.get("Result Size"))
            snap.peak_execution_memory_bytes = num(m.get("Peak Execution Memory"))
            snap.memory_spilled_bytes = num(m.get("Memory Bytes Spilled"))
            snap.disk_spilled_bytes = num(m.get("Disk Bytes Spilled"))
            inp = m.get("Input Metrics") or {}
            if inp:
                snap.input_bytes = num(inp.get("Bytes Read"))
                snap.input_records = num(inp.get("Records Read"))
            sr = m.get("Shuffle Read Metrics") or {}
            if sr:
                snap.shuffle_read_bytes = (num(sr.get("Remote Bytes Read")) or 0) + (
                    num(sr.get("Local Bytes Read")) or 0
                )
                snap.shuffle_read_records = num(sr.get("Total Records Read"))
                snap.shuffle_fetch_wait_ms = num(sr.get("Fetch Wait Time"))
            sw = m.get("Shuffle Write Metrics") or {}
            if sw:
                snap.shuffle_write_bytes = num(sw.get("Shuffle Bytes Written"))
            out = m.get("Output Metrics") or {}
            if out:
                snap.output_bytes = num(out.get("Bytes Written"))
        if exec_metrics:
            snap.executor_metrics = {str(k): float(v) for k, v in exec_metrics.items() if num(v) is not None}
        return snap

    def _attempt(
        self,
        e: dict[str, Any],
        key: tuple[int, int],
        info: dict[str, Any],
        end: dict[str, Any],
        reason: str,
        status: str,
        exid: str,
        snap: _Snap,
        speculative: bool,
    ) -> TaskAttempt:
        r = self.redactor
        desc = (
            end.get("Description") or end.get("Message") or end.get("Loss Reason") or end.get("Kill Reason") or reason
        )
        stack = end.get("Full Stack Trace")
        if not stack and end.get("Stack Trace"):
            frames = end.get("Stack Trace") or []
            cls = end.get("Class Name") or ""
            lines = [f"{cls}: {end.get('Description', '')}"]
            for f in frames[:200]:
                if isinstance(f, dict):
                    lines.append(
                        f"\tat {f.get('Declaring Class', '?')}.{f.get('Method Name', '?')}"
                        f"({f.get('File Name', 'Unknown Source')}:{f.get('Line Number', -1)})"
                    )
            stack = "\n".join(lines)
        fetch = None
        if reason == "FetchFailed":
            bm = end.get("Block Manager Address") or {}
            fetch = {
                "executor_id": str(bm.get("Executor ID")) if bm.get("Executor ID") is not None else None,
                "host": r.redact_text(str(bm.get("Host", ""))) if bm.get("Host") else None,
                "shuffle_id": _int(end.get("Shuffle ID")),
                "map_id": _int(end.get("Map ID")),
                "map_index": _int(end.get("Map Index")),
                "reduce_id": _int(end.get("Reduce ID")),
            }
        host = info.get("Host")
        return TaskAttempt(
            task_id=_int(info.get("Task ID"), -1) or 0,
            stage_id=key[0],
            stage_attempt=key[1],
            index=_int(info.get("Index")),
            attempt=_int(info.get("Attempt"), 0) or 0,
            executor_id=exid,
            host=r.redact_text(str(host)) if host else None,
            launch_ms=_int(info.get("Launch Time")),
            finish_ms=_int(info.get("Finish Time")),
            status=status,
            reason=reason,
            exception_class=str(end["Class Name"]) if end.get("Class Name") else None,
            description=self._bounded_text(str(desc), 4000),
            stack_trace=self._bounded_text(str(stack)) if stack else None,
            speculative=speculative,
            locality=info.get("Locality"),
            exit_caused_by_app=end.get("Exit Caused By App"),
            loss_reason=self._bounded_text(str(end["Loss Reason"]), 2000) if end.get("Loss Reason") else None,
            kill_reason=self._bounded_text(str(end["Kill Reason"]), 1000) if end.get("Kill Reason") else None,
            fetch_failed=fetch,
            metrics=snap.model(),
        )


def _sort_key(executor_id: str) -> tuple[int, str]:
    return (int(executor_id), "") if executor_id.isdigit() else (10**9, executor_id)


def _fingerprint(ops: list[SQLOperator]) -> str:
    text = "|".join(f"{o.depth}:{o.name}" for o in ops)
    return "plan:" + hashlib.sha256(text.encode()).hexdigest()[:16]
