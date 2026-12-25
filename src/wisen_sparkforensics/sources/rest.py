"""Spark REST API (live UI or History Server) -> :class:`ExecutionModel`. GET requests only.

The REST API exposes aggregates, not every listener event: per-stage totals, executor
summaries, failed-task lists and SQL executions. The model built from it therefore lacks some
detail an event log has (exact task end reasons beyond the failed-task sample, executor peak
metrics on older versions); investigations record that as a coverage limitation.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, urlparse

import httpx

from ..exceptions import EvidenceSourceError
from ..models.execution import (
    ApplicationInfo,
    Distribution,
    ExecutionModel,
    Executor,
    Job,
    ParseDiagnostics,
    SQLExecution,
    SQLOperator,
    StageAttempt,
    TaskAttempt,
    TaskMetricsSnapshot,
)
from ..security.redaction import DEFAULT_REDACTOR, Redactor
from ..utils.units import parse_iso_ms


def _ts(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int | float):
        return int(value)
    return parse_iso_ms(str(value).replace("GMT", "Z"))


class SparkRestClient:
    """Read-only client for ``/api/v1``. ``base_url`` is the UI or History Server root."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        headers: dict[str, str] | None = None,
        max_failed_tasks_per_stage: int = 200,
        verify: bool | str = True,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https"):
            raise EvidenceSourceError(f"REST base URL must be http(s): {base_url!r}")
        self.base = base_url.rstrip("/") + "/api/v1"
        self.client = httpx.Client(
            timeout=timeout, transport=transport, headers=headers or {}, verify=verify, follow_redirects=False
        )
        self.max_failed = max_failed_tasks_per_stage
        self.requests = 0

    def get(self, path: str, **params: Any) -> Any:
        self.requests += 1
        try:
            r = self.client.get(self.base + path, params={k: v for k, v in params.items() if v is not None})
        except httpx.HTTPError as exc:
            raise EvidenceSourceError(f"GET {path} failed: {exc}") from exc
        if r.status_code == 404:
            return None
        if r.status_code >= 400:
            raise EvidenceSourceError(f"GET {path} returned HTTP {r.status_code}")
        return r.json()

    def applications(self) -> list[dict[str, Any]]:
        return self.get("/applications") or []

    def close(self) -> None:
        self.client.close()


def model_from_rest(
    client: SparkRestClient, app_id: str, *, attempt: str | None = None, redactor: Redactor | None = None
) -> ExecutionModel:
    red = redactor or DEFAULT_REDACTOR
    root = f"/applications/{quote(app_id, safe='')}" + (f"/{quote(attempt, safe='')}" if attempt else "")
    diag = ParseDiagnostics(notes=[f"built from REST API {client.base}"])
    model = ExecutionModel(diagnostics=diag, source=f"rest:{client.base}{root}")
    caps = {"rest-api"}
    info = client.get(f"/applications/{quote(app_id, safe='')}")
    if info is None:
        raise EvidenceSourceError(f"application {app_id} not found at {client.base}")
    attempts = info.get("attempts") or [{}]
    att = next((a for a in attempts if attempt is None or a.get("attemptId") == attempt), attempts[0])
    model.app = ApplicationInfo(
        app_id=app_id,
        app_name=str(info.get("name", "")),
        attempt_id=att.get("attemptId"),
        spark_version=att.get("appSparkVersion"),
        start_ms=_ts(att.get("startTimeEpoch") or att.get("startTime")),
        end_ms=_ts(att.get("endTimeEpoch") or att.get("endTime")) if att.get("completed") else None,
        ended=bool(att.get("completed")),
        in_progress=not bool(att.get("completed")),
        user=red.redact_text(str(att.get("sparkUser", ""))) or None,
    )
    env = client.get(root + "/environment") or {}
    if env:
        caps.add("environment")
        props = {str(k): str(v) for k, v in (env.get("sparkProperties") or [])}
        model.environment.spark_properties = red.redact_config(props)
        runtime = env.get("runtime") or {}
        model.environment.jvm = {
            "Java Version": str(runtime.get("javaVersion", "")),
            "Scala Version": str(runtime.get("scalaVersion", "")),
        }
        sysprops = {str(k): str(v) for k, v in (env.get("systemProperties") or [])}
        model.environment.system_properties = red.redact_config(
            {
                k: sysprops[k]
                for k in ("java.version", "java.vendor", "os.name", "os.arch", "user.timezone")
                if k in sysprops
            }
        )
        from ..utils.classpath import jar_origins

        model.environment.classpath_origins = jar_origins(
            (str(e[0]), str(e[1]) if len(e) > 1 else "")
            for e in env.get("classpathEntries") or []
            if isinstance(e, list | tuple) and e
        )
        model.environment.classpath_jars = sorted(model.environment.classpath_origins)
        model.app.master = model.environment.spark_properties.get("spark.master")
    for j in client.get(root + "/jobs") or []:
        model.jobs.append(
            Job(
                job_id=int(j["jobId"]),
                submission_ms=_ts(j.get("submissionTime")),
                completion_ms=_ts(j.get("completionTime")),
                stage_ids=[int(s) for s in j.get("stageIds") or []],
                result="SUCCEEDED"
                if j.get("status") == "SUCCEEDED"
                else ("FAILED" if j.get("status") == "FAILED" else "UNKNOWN"),
                description=red.redact_text(str(j.get("description") or j.get("name") or ""))[:300],
                job_group=j.get("jobGroup"),
            )
        )
    caps.add("task-metrics")
    for s in client.get(root + "/stages", details="false") or []:
        st = StageAttempt(
            stage_id=int(s["stageId"]),
            attempt=int(s.get("attemptId", 0)),
            name=str(s.get("name", ""))[:300],
            details=red.redact_text(str(s.get("details", ""))[:1500]),
            num_tasks=int(s.get("numTasks", 0)),
            submission_ms=_ts(s.get("submissionTime")),
            first_launch_ms=_ts(s.get("firstTaskLaunchedTime")),
            completion_ms=_ts(s.get("completionTime")),
            status={"COMPLETE": "COMPLETE", "FAILED": "FAILED", "ACTIVE": "ACTIVE", "SKIPPED": "SKIPPED"}.get(
                str(s.get("status")), "PENDING"
            ),
            failure_reason=red.redact_text(str(s["failureReason"])[:20000]) if s.get("failureReason") else None,
            succeeded=int(s.get("numCompleteTasks", 0)),
            failed=int(s.get("numFailedTasks", 0)),
            killed=int(s.get("numKilledTasks", 0)),
            run_time_ms=float(s.get("executorRunTime") or 0),
            cpu_time_ns=float(s.get("executorCpuTime") or 0),
            gc_time_ms=float(s.get("jvmGcTime") or 0),
            memory_spilled_bytes=float(s.get("memoryBytesSpilled") or 0),
            disk_spilled_bytes=float(s.get("diskBytesSpilled") or 0),
            input_bytes=float(s.get("inputBytes") or 0),
            input_records=float(s.get("inputRecords") or 0),
            output_bytes=float(s.get("outputBytes") or 0),
            shuffle_read_bytes=float(s.get("shuffleReadBytes") or 0),
            shuffle_remote_read_bytes=float(s.get("shuffleRemoteBytesRead") or 0),
            shuffle_fetch_wait_ms=float(s.get("shuffleFetchWaitTime") or 0),
            shuffle_write_bytes=float(s.get("shuffleWriteBytes") or 0),
            result_size=Distribution(),
        )
        st.tasks_ended = st.succeeded + st.failed + st.killed
        model.stages.append(st)
        if st.failed:
            tasks = (
                client.get(
                    f"{root}/stages/{st.stage_id}/{st.attempt}/taskList", length=client.max_failed, status="FAILED"
                )
                or []
            )
            for t in tasks:
                if str(t.get("status")) != "FAILED":
                    continue
                err = str(t.get("errorMessage") or "")
                launch = _ts(t.get("launchTime"))
                dur = t.get("duration")
                tm = t.get("taskMetrics") or {}
                st.failure_reasons["ExceptionFailure" if err else "Unknown"] = (
                    st.failure_reasons.get("ExceptionFailure", 0) + 1
                )
                idx = t.get("index")
                if idx is not None:
                    st.failed_partitions[int(idx)] = st.failed_partitions.get(int(idx), 0) + 1
                exid = str(t.get("executorId"))
                st.failures_by_executor[exid] = st.failures_by_executor.get(exid, 0) + 1
                model.task_failures.append(
                    TaskAttempt(
                        task_id=int(t.get("taskId", -1)),
                        stage_id=st.stage_id,
                        stage_attempt=st.attempt,
                        index=int(idx) if idx is not None else None,
                        attempt=int(t.get("attempt", 0)),
                        executor_id=exid,
                        host=red.redact_text(str(t.get("host", ""))) or None,
                        launch_ms=launch,
                        finish_ms=(launch + int(dur)) if launch is not None and dur is not None else None,
                        status="FAILED",
                        reason=_reason_from_error(err),
                        description=red.redact_text(err.split("\n", 1)[0][:4000]),
                        stack_trace=red.redact_text(err[:20000]) or None,
                        speculative=bool(t.get("speculative")),
                        locality=t.get("taskLocality"),
                        metrics=TaskMetricsSnapshot(
                            run_time_ms=tm.get("executorRunTime"),
                            gc_time_ms=tm.get("jvmGcTime"),
                            peak_execution_memory_bytes=tm.get("peakExecutionMemory"),
                            result_size_bytes=tm.get("resultSize"),
                        ),
                    )
                )
    jobs_by_stage: dict[int, list[int]] = {}
    for j in model.jobs:
        for sid in j.stage_ids:
            jobs_by_stage.setdefault(sid, []).append(j.job_id)
    for st in model.stages:
        st.job_ids = jobs_by_stage.get(st.stage_id, [])
    for e in client.get(root + "/allexecutors") or []:
        host = str(e.get("hostPort", "")).rsplit(":", 1)[0]
        ex = Executor(
            executor_id=str(e.get("id")),
            host=red.redact_text(host) or None,
            cores=e.get("totalCores"),
            added_ms=_ts(e.get("addTime")),
            removed_ms=_ts(e.get("removeTime")),
            removed_reason=red.redact_text(str(e["removeReason"])) if e.get("removeReason") else None,
            max_storage_memory=e.get("maxMemory"),
            tasks_ended=int(e.get("totalTasks", 0)),
            tasks_failed=int(e.get("failedTasks", 0)),
            gc_time_ms=float(e.get("totalGCTime") or 0),
            run_time_ms=float(e.get("totalDuration") or 0),
            peak_metrics={
                str(k): float(v) for k, v in (e.get("peakMemoryMetrics") or {}).items() if isinstance(v, int | float)
            },
        )
        model.executors.append(ex)
    caps.add("executor-lifecycle")
    sql = client.get(root + "/sql", details="true", planDescription="true", length=500)
    for q in sql or []:
        caps.add("sql-executions")
        exe = SQLExecution(
            execution_id=int(q.get("id", -1)),
            description=red.redact_sql(str(q.get("description", ""))[:1000]),
            start_ms=_ts(q.get("submissionTime")),
            physical_plan_text=red.redact_sql(str(q.get("planDescription", ""))[:8000]),
            job_ids=[
                int(x)
                for x in (q.get("successJobIds") or []) + (q.get("failedJobIds") or []) + (q.get("runningJobIds") or [])
            ],
        )
        if exe.start_ms is not None and q.get("duration") is not None:
            exe.end_ms = exe.start_ms + int(q["duration"])
        if q.get("status") == "FAILED":
            exe.error_message = "SQL execution failed (REST API does not include the error message)"
        for i, n in enumerate(q.get("nodes") or []):
            metrics: dict[str, float] = {}
            for m in n.get("metrics") or []:
                try:
                    metrics[str(m.get("name"))] = float(str(m.get("value", "")).split(" ")[0].replace(",", ""))
                except ValueError:
                    continue
            exe.operators.append(
                SQLOperator(node_id=int(n.get("nodeId", i)), name=str(n.get("nodeName", "?")), metrics=metrics)
            )
        model.sql.append(exe)
    model.capabilities = sorted(caps)
    diag.notes.append(f"{client.requests} REST requests")
    return model


def _reason_from_error(err: str) -> str:
    if err.startswith("FetchFailed"):
        return "FetchFailed"
    if err.startswith("ExecutorLostFailure"):
        return "ExecutorLostFailure"
    if err.startswith("TaskKilled"):
        return "TaskKilled"
    if err.startswith("TaskCommitDenied"):
        return "TaskCommitDenied"
    return "ExceptionFailure"
