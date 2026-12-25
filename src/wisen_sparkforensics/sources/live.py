"""Live, read-only collection from an active SparkSession (classic or Spark Connect).

What this module calls is limited to getters: application id, version, configuration, the
UI address, ``statusTracker()`` (classic only) and streaming query status/progress. It never
sets configuration, job groups or local properties, never runs an action and never touches the
JVM through private handles. When the Spark UI is reachable, the REST API supplies the detail.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ApplicationInfo, ExecutionModel, Executor, ParseDiagnostics, StageAttempt, StreamingQuery
from ..security.redaction import DEFAULT_REDACTOR, Redactor
from ..sources.streaming import queries_from_records
from ..utils.logging import get_logger

log = get_logger("live")


def is_connect_session(spark: Any) -> bool:
    return "connect" in type(spark).__module__


@dataclass
class LiveSnapshot:
    app_id: str | None
    spark_version: str | None
    connect: bool
    ui_url: str | None
    conf: dict[str, str] = field(default_factory=dict)
    active_jobs: list[int] = field(default_factory=list)
    active_stages: list[dict[str, Any]] = field(default_factory=list)
    executors: list[dict[str, Any]] = field(default_factory=list)
    streams: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class LiveSparkSource:
    def __init__(self, spark: Any, *, redactor: Redactor | None = None) -> None:
        self.spark = spark
        self.redactor = redactor or DEFAULT_REDACTOR
        self.connect = is_connect_session(spark)

    def _try(self, label: str, fn: Any, default: Any = None) -> Any:
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - every live probe is optional; absence is recorded
            log.debug("live probe %s unavailable: %s", label, exc)
            return default

    def snapshot(self) -> LiveSnapshot:
        spark = self.spark
        version = self._try("version", lambda: spark.version)
        if self.connect:
            app_id = self._try("app id", lambda: spark.conf.get("spark.app.id", None))
            conf = self._try("conf", lambda: dict(spark.conf.getAll), {}) or {}
            ui = None
            notes = [
                "Spark Connect session: SparkContext, statusTracker and the UI address are not available remotely."
            ]
        else:
            sc = spark.sparkContext
            app_id = self._try("app id", lambda: sc.applicationId)
            conf = self._try("conf", lambda: dict(sc.getConf().getAll()), {}) or {}
            ui = self._try("ui", lambda: sc.uiWebUrl)
            notes = []
        snap = LiveSnapshot(
            app_id,
            version,
            self.connect,
            ui,
            self.redactor.redact_config({str(k): str(v) for k, v in conf.items()}),
            notes=notes,
        )
        if not self.connect:
            tracker = self._try("statusTracker", lambda: spark.sparkContext.statusTracker())
            if tracker is not None:
                snap.active_jobs = list(self._try("jobs", tracker.getActiveJobsIds, []) or [])
                for sid in self._try("stages", tracker.getActiveStageIds, []) or []:
                    info = self._try("stage info", lambda s=sid: tracker.getStageInfo(s))
                    if info is not None:
                        snap.active_stages.append(
                            {
                                "stage_id": info.stageId,
                                "attempt": info.currentAttemptId,
                                "name": info.name,
                                "num_tasks": info.numTasks,
                                "active": info.numActiveTasks,
                                "completed": info.numCompletedTasks,
                                "failed": info.numFailedTasks,
                            }
                        )
        for q in self._try("streams", lambda: list(spark.streams.active), []) or []:
            snap.streams.append(self.stream_status(q))
        return snap

    def stream_status(self, query: Any) -> dict[str, Any]:
        status = self._try("status", lambda: query.status, {}) or {}
        recent = self._try("recentProgress", lambda: query.recentProgress, []) or []
        exc = self._try("exception", query.exception)
        return {
            "id": str(self._try("id", lambda: query.id, "")),
            "run_id": str(self._try("runId", lambda: query.runId, "")),
            "name": self._try("name", lambda: query.name),
            "is_active": self._try("isActive", lambda: query.isActive),
            "status": dict(status) if isinstance(status, dict) else {},
            "recent_progress": [p if isinstance(p, dict) else json.loads(str(p)) for p in recent],
            "exception": self.redactor.redact_text(str(exc))[:20000] if exc is not None else None,
        }

    def stream_query(self, query_id: str) -> StreamingQuery | None:
        q = self._try("streams.get", lambda: self.spark.streams.get(query_id))
        if q is None:
            return None
        st = self.stream_status(q)
        queries = queries_from_records(st["recent_progress"], redactor=self.redactor)
        query = queries[0] if queries else StreamingQuery(query_id=st["id"], name=st["name"])
        if st["exception"]:
            query.exception = st["exception"]
        return query

    def model(self, snap: LiveSnapshot | None = None) -> ExecutionModel:
        """A model from the snapshot alone (used when the REST API is unreachable)."""
        s = snap or self.snapshot()
        model = ExecutionModel(
            app=ApplicationInfo(
                app_id=s.app_id, spark_version=s.spark_version, in_progress=True, master=s.conf.get("spark.master")
            ),
            diagnostics=ParseDiagnostics(notes=["live status snapshot (no task-level detail)", *s.notes]),
            source="live-session",
        )
        model.environment.spark_properties = s.conf
        for st in s.active_stages:
            model.stages.append(
                StageAttempt(
                    stage_id=int(st["stage_id"]),
                    attempt=int(st["attempt"]),
                    name=str(st["name"]),
                    num_tasks=int(st["num_tasks"]),
                    status="ACTIVE",
                    failed=int(st["failed"]),
                    succeeded=int(st["completed"]),
                )
            )
        model.executors.append(Executor(executor_id="driver"))
        for stream in s.streams:
            qs = queries_from_records(stream["recent_progress"], redactor=self.redactor)
            q = qs[0] if qs else StreamingQuery(query_id=stream["id"], name=stream["name"])
            q.exception = stream["exception"]
            model.streaming.append(q)
        model.capabilities = ["live-status"] + (["streaming-progress"] if s.streams else [])
        return model
