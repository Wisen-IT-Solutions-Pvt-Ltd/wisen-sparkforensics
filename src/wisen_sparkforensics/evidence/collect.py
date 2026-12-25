"""Turn a reconstructed :class:`ExecutionModel` into original evidence records.

Only records that matter for an investigation become evidence: failures, removals, exclusions,
terminations, the environment snapshot and the application lifecycle. Everything stays
available in the model; evidence is the citable subset.
"""

from __future__ import annotations

import hashlib

from ..models.common import Reliability, SourceType
from ..models.execution import ExecutionModel
from .store import EvidenceStore

_KEY_SETTINGS = (
    "spark.master",
    "spark.submit.deployMode",
    "spark.executor.memory",
    "spark.executor.memoryOverhead",
    "spark.executor.memoryOverheadFactor",
    "spark.executor.cores",
    "spark.executor.instances",
    "spark.executor.pyspark.memory",
    "spark.driver.memory",
    "spark.driver.memoryOverhead",
    "spark.driver.maxResultSize",
    "spark.memory.fraction",
    "spark.memory.storageFraction",
    "spark.memory.offHeap.enabled",
    "spark.memory.offHeap.size",
    "spark.sql.shuffle.partitions",
    "spark.sql.adaptive.enabled",
    "spark.sql.adaptive.skewJoin.enabled",
    "spark.sql.ansi.enabled",
    "spark.dynamicAllocation.enabled",
    "spark.shuffle.service.enabled",
    "spark.decommission.enabled",
    "spark.serializer",
    "spark.task.maxFailures",
    "spark.speculation",
    "spark.network.timeout",
    "spark.executor.heartbeatInterval",
)


def collect_from_model(model: ExecutionModel, store: EvidenceStore) -> None:
    src = SourceType.EVENT_LOG
    loc = model.source or "event-log"
    app = model.app
    comps = {"application": app.app_id}
    store.record(
        src,
        loc,
        "application-start",
        f"Application {app.app_name!r} ({app.app_id}) started; Spark {app.spark_version or 'unknown'}.",
        key="app-start",
        logical_key="app",
        time_ms=app.start_ms,
        components=comps,
        attributes={
            "app_id": app.app_id,
            "app_name": app.app_name,
            "attempt_id": app.attempt_id,
            "spark_version": app.spark_version,
            "master": app.master,
            "deploy_mode": app.deploy_mode,
        },
    )
    if app.ended:
        store.record(
            src,
            loc,
            "application-end",
            f"Application ended after {((app.duration_ms or 0) / 1000):.1f} s.",
            key="app-end",
            logical_key="app-end",
            time_ms=app.end_ms,
            components=comps,
        )
    props = model.environment.spark_properties
    if props:
        digest = hashlib.sha256("\n".join(f"{k}={v}" for k, v in sorted(props.items())).encode()).hexdigest()[:16]
        store.record(
            src,
            loc,
            "environment",
            f"Environment snapshot: {len(props)} Spark properties, Java {model.environment.java_version or 'unknown'}.",
            key="environment",
            logical_key="env",
            time_ms=app.start_ms,
            components=comps,
            attributes={
                "settings": {k: props[k] for k in _KEY_SETTINGS if k in props},
                "properties_hash": digest,
                "java": model.environment.java_version,
                "jars": len(model.environment.classpath_jars),
            },
        )
    for ex in model.executors:
        if ex.removed_ms is None and not ex.excluded:
            continue
        if ex.removed_ms is not None:
            store.record(
                src,
                loc,
                "executor-removed",
                f"Executor {ex.executor_id} on {ex.host or 'unknown host'} removed: {ex.removed_reason or 'no reason recorded'}",
                key=f"executor-removed:{ex.executor_id}:{ex.removed_ms}",
                logical_key=f"executor:{ex.executor_id}",
                time_ms=ex.removed_ms,
                components={"executor": ex.executor_id, "host": ex.host},
                attributes={
                    "reason": ex.removed_reason,
                    "added_ms": ex.added_ms,
                    "lifetime_ms": ex.lifetime_ms,
                    "tasks_running_at_removal": ex.tasks_running_at_removal,
                    "tasks_failed": ex.tasks_failed,
                    "peak_metrics": {k: v for k, v in ex.peak_metrics.items() if "Memory" in k or "GC" in k},
                },
            )
        for i, exc in enumerate(ex.excluded):
            store.record(
                src,
                loc,
                "executor-excluded" if not exc.lifted else "executor-unexcluded",
                f"Executor {ex.executor_id} {'excluded' if not exc.lifted else 'un-excluded'}"
                + (f" for stage {exc.stage}" if exc.stage else "")
                + (f" after {exc.task_failures} task failures" if exc.task_failures else "")
                + ".",
                key=f"excluded:{ex.executor_id}:{i}",
                logical_key=f"excluded:{ex.executor_id}:{i}",
                time_ms=exc.time_ms,
                components={"executor": ex.executor_id, "stage": exc.stage},
                attributes={"task_failures": exc.task_failures, "scope": exc.scope},
            )
    for i, nx in enumerate(model.node_exclusions):
        store.record(
            src,
            loc,
            "node-excluded",
            f"Node {nx.target} excluded ({nx.scope}).",
            key=f"node-excluded:{i}",
            logical_key=f"node-excluded:{i}",
            time_ms=nx.time_ms,
            components={"host": nx.target, "stage": nx.stage},
            attributes={"failures": nx.task_failures},
        )
    for job in model.failed_jobs:
        store.record(
            src,
            loc,
            "job-failed",
            f"Job {job.job_id} failed: {(job.failure or 'no message').splitlines()[0][:300]}",
            key=f"job:{job.job_id}",
            logical_key=f"job:{job.job_id}",
            time_ms=job.completion_ms,
            components={"job": job.job_id, "sql": job.sql_execution_id},
            attributes={"stage_ids": job.stage_ids[:50], "description": job.description, "failure": job.failure},
        )
    for st in model.stages:
        if st.status != "FAILED" and st.attempt == 0 and not st.failed:
            continue
        cat = "stage-failed" if st.status == "FAILED" else ("stage-retry" if st.attempt > 0 else "stage-task-failures")
        summary = (
            f"Stage {st.stage_id} attempt {st.attempt} failed: {(st.failure_reason or '').splitlines()[0][:300]}"
            if st.status == "FAILED"
            else f"Stage {st.stage_id} attempt {st.attempt} {st.status.lower()} with {st.failed} failed task attempt(s)."
        )
        store.record(
            src,
            loc,
            cat,
            summary,
            key=f"stage:{st.key}",
            logical_key=f"stage:{st.key}",
            time_ms=st.completion_ms or st.submission_ms,
            components={"stage": st.key, "sql": st.sql_execution_id},
            attributes={
                "name": st.name,
                "status": st.status,
                "num_tasks": st.num_tasks,
                "failed": st.failed,
                "killed": st.killed,
                "failure_reasons": st.failure_reasons,
                "failure_reason": st.failure_reason,
                "job_ids": st.job_ids,
            },
        )
    for t in model.task_failures:
        if t.status not in ("FAILED", "KILLED"):
            continue
        first = (t.description or t.reason).splitlines()[0][:300] if (t.description or t.reason) else t.reason
        store.record(
            src,
            loc,
            "task-failed" if t.status == "FAILED" else "task-killed",
            f"Task {t.task_id} (partition {t.index}, attempt {t.attempt}) in stage {t.stage_id}.{t.stage_attempt} "
            f"on executor {t.executor_id}: {t.reason}: {first}",
            key=f"task:{t.task_id}",
            logical_key=f"task:{t.task_id}",
            time_ms=t.finish_ms,
            components={
                "stage": f"{t.stage_id}.{t.stage_attempt}",
                "task": t.task_id,
                "executor": t.executor_id,
                "host": t.host,
            },
            attributes={
                "reason": t.reason,
                "exception_class": t.exception_class,
                "partition": t.index,
                "attempt": t.attempt,
                "speculative": t.speculative,
                "duration_ms": t.duration_ms,
                "loss_reason": t.loss_reason,
                "exit_caused_by_app": t.exit_caused_by_app,
                "kill_reason": t.kill_reason,
                "fetch_failed": t.fetch_failed,
                "gc_time_ms": t.metrics.gc_time_ms,
                "peak_execution_memory": t.metrics.peak_execution_memory_bytes,
                "heap_used": t.metrics.executor_metrics.get("JVMHeapMemory"),
            },
        )
    for q in model.sql:
        if not q.error_message:
            continue
        store.record(
            src,
            loc,
            "sql-failed",
            f"SQL execution {q.execution_id} failed: {q.error_message.splitlines()[0][:300]}",
            key=f"sql:{q.execution_id}",
            logical_key=f"sql:{q.execution_id}",
            time_ms=q.end_ms,
            components={"sql": q.execution_id},
            attributes={"description": q.description[:500], "jobs": q.job_ids, "plan_fingerprint": q.plan_fingerprint},
        )
    for sq in model.streaming:
        if sq.exception or sq.terminated_ms is not None:
            store.record(
                src,
                loc,
                "streaming-terminated",
                f"Streaming query {sq.name or sq.query_id} terminated"
                + (
                    f" with exception: {sq.exception.splitlines()[0][:300]}"
                    if sq.exception
                    else " without an exception."
                ),
                key=f"stream:{sq.query_id}:{sq.terminated_ms}",
                logical_key=f"stream:{sq.query_id}",
                time_ms=sq.terminated_ms,
                components={"query": sq.query_id},
                attributes={"error_class": sq.error_class, "run_ids": sq.run_ids, "batches": len(sq.progress)},
            )
    for i, u in enumerate(model.unschedulable):
        if u.removed:
            continue
        store.record(
            src,
            loc,
            "unschedulable",
            f"Task set of stage {u.stage_id}.{u.stage_attempt} became unschedulable (no executor could run it).",
            key=f"unschedulable:{i}",
            logical_key=f"unschedulable:{i}",
            time_ms=u.time_ms,
            components={"stage": f"{u.stage_id}.{u.stage_attempt}"},
            reliability=Reliability.AUTHORITATIVE,
        )
