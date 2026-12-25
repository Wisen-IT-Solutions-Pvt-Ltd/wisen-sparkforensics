"""Synthetic Spark event logs in Spark's own JSON format (field names as written by JsonProtocol).

Used by the unit tests and by ``tests/fixtures/generate_synthetic.py``. Scenarios that local mode
cannot produce safely (lost executors, container memory kills, fetch failures after node loss,
preemption) are built here from the documented event shapes.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import httpx

from wisen_sparkforensics.config import ForensicsConfig
from wisen_sparkforensics.core.inputs import InvestigationInputs
from wisen_sparkforensics.eventlogs.parser import ForensicEventLogParser, ParserOptions
from wisen_sparkforensics.evidence.collect import collect_from_model
from wisen_sparkforensics.evidence.store import EvidenceStore
from wisen_sparkforensics.models.execution import ExecutionModel, ParseDiagnostics
from wisen_sparkforensics.rules.context import RuleContext
from wisen_sparkforensics.sources.gclog import GCLogParser
from wisen_sparkforensics.sources.logs import LogParser
from wisen_sparkforensics.sources.platform import PlatformEvidence

T0 = 1_798_000_000_000
GB = 1024**3
MB = 1024**2

OOM_TRACE = (
    "java.lang.OutOfMemoryError: Java heap space\n\tat java.util.Arrays.copyOf(Arrays.java:3236)\n"
    "\tat org.apache.spark.sql.catalyst.expressions.UnsafeRow.copy(UnsafeRow.java:530)\n"
    "\tat org.apache.spark.sql.execution.aggregate.HashAggregateExec.doExecute(HashAggregateExec.scala:120)"
)


def metrics(
    run: float = 1000,
    gc: float = 10,
    cpu_ns: float | None = None,
    input_bytes: float | None = None,
    records: float | None = None,
    shuffle_read: float | None = None,
    shuffle_write: float | None = None,
    spill_mem: float = 0,
    spill_disk: float = 0,
    peak: float = 0,
    result: float = 1000,
    fetch_wait: float = 0,
    write_time_ns: float = 0,
    deser: float = 5,
) -> dict[str, Any]:
    m: dict[str, Any] = {
        "Executor Deserialize Time": deser,
        "Executor Run Time": run,
        "Executor CPU Time": cpu_ns if cpu_ns is not None else run * 1e6 * 0.8,
        "Result Size": result,
        "JVM GC Time": gc,
        "Result Serialization Time": 0,
        "Memory Bytes Spilled": spill_mem,
        "Disk Bytes Spilled": spill_disk,
        "Peak Execution Memory": peak,
    }
    if input_bytes is not None:
        m["Input Metrics"] = {"Bytes Read": input_bytes, "Records Read": records or 0}
    if shuffle_read is not None:
        m["Shuffle Read Metrics"] = {
            "Remote Blocks Fetched": 1,
            "Local Blocks Fetched": 1,
            "Fetch Wait Time": fetch_wait,
            "Remote Bytes Read": shuffle_read * 0.7,
            "Local Bytes Read": shuffle_read * 0.3,
            "Total Records Read": records or 0,
        }
    if shuffle_write is not None:
        m["Shuffle Write Metrics"] = {
            "Shuffle Bytes Written": shuffle_write,
            "Shuffle Write Time": write_time_ns,
            "Shuffle Records Written": records or 0,
        }
    return m


def exception_failure(text: str) -> dict[str, Any]:
    first = text.split("\n", 1)[0]
    cls, _, desc = first.partition(": ")
    return {
        "Reason": "ExceptionFailure",
        "Class Name": cls.strip(),
        "Description": desc or first,
        "Stack Trace": [],
        "Full Stack Trace": text,
        "Accumulator Updates": [],
    }


def executor_lost(exec_id: str, reason: str, by_app: bool = True) -> dict[str, Any]:
    return {
        "Reason": "ExecutorLostFailure",
        "Executor ID": exec_id,
        "Exit Caused By App": by_app,
        "Loss Reason": reason,
    }


def fetch_failed(
    exec_id: str, host: str, shuffle: int = 0, map_id: int = 1, reduce_id: int = 0, msg: str = ""
) -> dict[str, Any]:
    return {
        "Reason": "FetchFailed",
        "Block Manager Address": {"Executor ID": exec_id, "Host": host, "Port": 7337},
        "Shuffle ID": shuffle,
        "Map ID": map_id,
        "Map Index": map_id,
        "Reduce ID": reduce_id,
        "Message": msg or f"org.apache.spark.shuffle.FetchFailedException: Failed to connect to {host}:7337",
    }


class EventLogBuilder:
    def __init__(
        self,
        *,
        app_id: str = "application_1798000000000_0001",
        name: str = "etl-job",
        spark: str = "4.0.5",
        conf: dict[str, str] | None = None,
        java: str = "17.0.10",
        start: int = T0,
        ended: bool = True,
    ) -> None:
        self.events: list[dict[str, Any]] = []
        self.t = start
        self.app_id = app_id
        self.ended_default = ended
        base = {
            "spark.master": "yarn",
            "spark.submit.deployMode": "cluster",
            "spark.app.id": app_id,
            "spark.app.name": name,
            "spark.executor.memory": "4g",
            "spark.executor.cores": "4",
            "spark.driver.memory": "2g",
        }
        base.update(conf or {})
        self.conf = base
        self.add({"Event": "SparkListenerLogStart", "Spark Version": spark})
        self.add(
            {
                "Event": "SparkListenerResourceProfileAdded",
                "Resource Profile Id": 0,
                "Executor Resource Requests": {"memory": {"Resource Name": "memory", "Amount": 4096}},
                "Task Resource Requests": {"cpus": {"Resource Name": "cpus", "Amount": 1.0}},
            }
        )
        self.add(
            {
                "Event": "SparkListenerEnvironmentUpdate",
                "JVM Information": {"Java Version": java, "Java Home": "/opt/java", "Scala Version": "version 2.13.16"},
                "Spark Properties": [[k, v] for k, v in base.items()],
                "Hadoop Properties": [],
                "System Properties": [["java.version", java]],
                "Metrics Properties": [],
                "Classpath Entries": [["/opt/spark/jars/spark-core_2.13-4.0.5.jar", "System Classpath"]],
            }
        )
        self.add(
            {
                "Event": "SparkListenerApplicationStart",
                "App Name": name,
                "App ID": app_id,
                "Timestamp": start,
                "User": "etl",
            }
        )
        self.add(
            {
                "Event": "SparkListenerBlockManagerAdded",
                "Block Manager ID": {"Executor ID": "driver", "Host": "driver-host", "Port": 1},
                "Maximum Memory": 1 * GB,
                "Timestamp": start,
            }
        )

    def add(self, ev: dict[str, Any]) -> EventLogBuilder:
        self.events.append(ev)
        return self

    def at(self, offset_ms: int) -> int:
        return T0 + offset_ms

    def classpath(self, jars: list[str]) -> EventLogBuilder:
        env = next(e for e in self.events if e["Event"] == "SparkListenerEnvironmentUpdate")
        env["Classpath Entries"] += [[f"/opt/jars/{j}", "Added By User"] for j in jars]
        return self

    def executor(
        self, exec_id: str, host: str = "node-1", cores: int = 4, at: int = 1000, peaks: dict[str, float] | None = None
    ) -> EventLogBuilder:
        self.add(
            {
                "Event": "SparkListenerExecutorAdded",
                "Timestamp": self.at(at),
                "Executor ID": exec_id,
                "Executor Info": {
                    "Host": host,
                    "Total Cores": cores,
                    "Log Urls": {"stderr": f"http://{host}:8042/logs/{exec_id}/stderr"},
                    "Attributes": {},
                    "Resources": {},
                    "Resource Profile Id": 0,
                    "Registration Time": self.at(at),
                    "Request Time": self.at(at - 200),
                },
            }
        )
        self.add(
            {
                "Event": "SparkListenerBlockManagerAdded",
                "Block Manager ID": {"Executor ID": exec_id, "Host": host, "Port": 7337},
                "Maximum Memory": 2 * GB,
                "Timestamp": self.at(at),
            }
        )
        return self

    def remove_executor(self, exec_id: str, reason: str, at: int) -> EventLogBuilder:
        return self.add(
            {
                "Event": "SparkListenerExecutorRemoved",
                "Timestamp": self.at(at),
                "Executor ID": exec_id,
                "Removed Reason": reason,
            }
        )

    def exclude_executor(self, exec_id: str, at: int, failures: int = 4) -> EventLogBuilder:
        return self.add(
            {
                "Event": "SparkListenerExecutorExcluded",
                "time": self.at(at),
                "executorId": exec_id,
                "taskFailures": failures,
            }
        )

    def job(
        self, job_id: int, stage_ids: list[int], at: int, *, sql: int | None = None, desc: str = ""
    ) -> EventLogBuilder:
        props: dict[str, str] = {"callSite.short": desc or f"count at etl.py:{10 + job_id}"}
        if sql is not None:
            props["spark.sql.execution.id"] = str(sql)
        return self.add(
            {
                "Event": "SparkListenerJobStart",
                "Job ID": job_id,
                "Submission Time": self.at(at),
                "Stage IDs": stage_ids,
                "Stage Infos": [
                    {"Stage ID": s, "Stage Attempt ID": 0, "Stage Name": f"stage {s}", "Number of Tasks": 1}
                    for s in stage_ids
                ],
                "Properties": props,
            }
        )

    def job_end(self, job_id: int, at: int, *, ok: bool = True, message: str = "") -> EventLogBuilder:
        result: dict[str, Any] = (
            {"Result": "JobSucceeded"}
            if ok
            else {"Result": "JobFailed", "Exception": {"Message": message, "Stack Trace": []}}
        )
        return self.add(
            {"Event": "SparkListenerJobEnd", "Job ID": job_id, "Completion Time": self.at(at), "Job Result": result}
        )

    def _stage_info(
        self,
        sid: int,
        attempt: int,
        n: int,
        name: str,
        parents: list[int],
        sub: int | None,
        comp: int | None,
        failure: str | None,
    ) -> dict[str, Any]:
        info: dict[str, Any] = {
            "Stage ID": sid,
            "Stage Attempt ID": attempt,
            "Stage Name": name,
            "Number of Tasks": n,
            "RDD Info": [],
            "Parent IDs": parents,
            "Details": f"{name}\norg.apache.spark.rdd.RDD.count",
            "Accumulables": [],
        }
        if sub is not None:
            info["Submission Time"] = self.at(sub)
        if comp is not None:
            info["Completion Time"] = self.at(comp)
        if failure:
            info["Failure Reason"] = failure
        return info

    def stage(
        self,
        sid: int,
        *,
        attempt: int = 0,
        n: int = 4,
        name: str | None = None,
        parents: list[int] | None = None,
        at: int = 2000,
        end: int | None = None,
        failure: str | None = None,
        sql: int | None = None,
        executor_peaks: dict[str, Any] | None = None,
    ) -> EventLogBuilder:
        nm = name or f"count at etl.py:{20 + sid}"
        props = {"spark.sql.execution.id": str(sql)} if sql is not None else {}
        self.add(
            {
                "Event": "SparkListenerStageSubmitted",
                "Stage Info": self._stage_info(sid, attempt, n, nm, parents or [], at, None, None),
                "Properties": props,
            }
        )
        self._pending_stage = (sid, attempt, n, nm, parents or [], at, end, failure)
        if executor_peaks:
            for exid, m in executor_peaks.items():
                self.add(
                    {
                        "Event": "SparkListenerStageExecutorMetrics",
                        "Executor ID": exid,
                        "Stage ID": sid,
                        "Stage Attempt ID": attempt,
                        "Executor Metrics": m,
                    }
                )
        return self

    def stage_end(
        self,
        sid: int,
        *,
        attempt: int = 0,
        n: int = 4,
        at: int = 9000,
        failure: str | None = None,
        name: str | None = None,
        parents: list[int] | None = None,
        sub: int = 2000,
    ) -> EventLogBuilder:
        nm = name or f"count at etl.py:{20 + sid}"
        return self.add(
            {
                "Event": "SparkListenerStageCompleted",
                "Stage Info": self._stage_info(sid, attempt, n, nm, parents or [], sub, at, failure),
            }
        )

    def task(
        self,
        sid: int,
        tid: int,
        *,
        index: int | None = None,
        attempt: int = 0,
        stage_attempt: int = 0,
        executor: str = "1",
        host: str = "node-1",
        launch: int = 2100,
        duration: int = 1000,
        end: dict[str, Any] | None = None,
        m: dict[str, Any] | None = None,
        speculative: bool = False,
        killed: bool = False,
        locality: str = "PROCESS_LOCAL",
        exec_metrics: dict[str, float] | None = None,
        start_event: bool = True,
    ) -> EventLogBuilder:
        idx = tid if index is None else index
        reason = end or {"Reason": "Success"}
        failed = reason.get("Reason") not in ("Success", "TaskKilled")
        info = {
            "Task ID": tid,
            "Index": idx,
            "Attempt": attempt,
            "Partition ID": idx,
            "Launch Time": self.at(launch),
            "Executor ID": executor,
            "Host": host,
            "Locality": locality,
            "Speculative": speculative,
            "Getting Result Time": 0,
            "Finish Time": self.at(launch + duration),
            "Failed": failed,
            "Killed": killed or reason.get("Reason") == "TaskKilled",
            "Accumulables": [],
        }
        if start_event:
            self.add(
                {
                    "Event": "SparkListenerTaskStart",
                    "Stage ID": sid,
                    "Stage Attempt ID": stage_attempt,
                    "Task Info": dict(info, **{"Finish Time": 0}),
                }
            )
        ev: dict[str, Any] = {
            "Event": "SparkListenerTaskEnd",
            "Stage ID": sid,
            "Stage Attempt ID": stage_attempt,
            "Task Type": "ResultTask",
            "Task End Reason": reason,
            "Task Info": info,
            "Task Metrics": m if m is not None else metrics(run=duration * 0.9),
        }
        if exec_metrics:
            ev["Task Executor Metrics"] = exec_metrics
        return self.add(ev)

    def sql(
        self,
        eid: int,
        *,
        at: int = 1500,
        end: int | None = None,
        desc: str = "select ...",
        error: str | None = None,
        plan: dict[str, Any] | None = None,
        final_plan: dict[str, Any] | None = None,
    ) -> EventLogBuilder:
        self.add(
            {
                "Event": "org.apache.spark.sql.execution.ui.SparkListenerSQLExecutionStart",
                "executionId": eid,
                "rootExecutionId": eid,
                "description": desc,
                "details": "",
                "physicalPlanDescription": "== Physical Plan ==",
                "sparkPlanInfo": plan
                or {
                    "nodeName": "AdaptiveSparkPlan",
                    "simpleString": "AdaptiveSparkPlan isFinalPlan=false",
                    "children": [],
                    "metadata": {},
                    "metrics": [],
                },
                "time": self.at(at),
                "modifiedConfigs": {},
            }
        )
        if final_plan:
            self.add(
                {
                    "Event": "org.apache.spark.sql.execution.ui.SparkListenerSQLAdaptiveExecutionUpdate",
                    "executionId": eid,
                    "physicalPlanDescription": "",
                    "sparkPlanInfo": final_plan,
                }
            )
        ev: dict[str, Any] = {
            "Event": "org.apache.spark.sql.execution.ui.SparkListenerSQLExecutionEnd",
            "executionId": eid,
            "time": self.at(end or at + 5000),
        }
        if error:
            ev["errorMessage"] = error
        return self.add(ev)

    def stream_progress(
        self,
        qid: str,
        batch: int,
        at: int,
        *,
        rows: float = 100,
        in_rps: float = 10,
        out_rps: float = 20,
        trigger_ms: float = 500,
        state_rows: float | None = None,
        watermark: str | None = None,
        run_id: str = "run-1",
        durations: dict[str, float] | None = None,
        dropped: float = 0,
        source_metrics: dict[str, Any] | None = None,
        name: str = "orders",
    ) -> EventLogBuilder:
        from datetime import datetime, timezone

        ts = datetime.fromtimestamp(self.at(at) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        p: dict[str, Any] = {
            "id": qid,
            "runId": run_id,
            "name": name,
            "timestamp": ts,
            "batchId": batch,
            "numInputRows": rows,
            "inputRowsPerSecond": in_rps,
            "processedRowsPerSecond": out_rps,
            "durationMs": durations
            or {
                "triggerExecution": trigger_ms,
                "addBatch": trigger_ms * 0.8,
                "getBatch": 1,
                "latestOffset": 1,
                "queryPlanning": 5,
                "walCommit": 5,
                "commitOffsets": 5,
            },
            "eventTime": {"watermark": watermark} if watermark else {},
            "stateOperators": []
            if state_rows is None
            else [
                {
                    "operatorName": "stateStoreSave",
                    "numRowsTotal": state_rows,
                    "numRowsUpdated": 10,
                    "memoryUsedBytes": state_rows * 100,
                    "numRowsDroppedByWatermark": dropped,
                }
            ],
            "sources": [
                {
                    "description": "KafkaV2[Subscribe[orders]]",
                    "startOffset": "{}",
                    "endOffset": "{}",
                    "latestOffset": "{}",
                    "numInputRows": rows,
                    "metrics": source_metrics or {},
                }
            ],
            "sink": {"description": "DeltaSink[/tables/out]", "numOutputRows": rows},
        }
        return self.add(
            {"Event": "org.apache.spark.sql.streaming.StreamingQueryListener$QueryProgressEvent", "progress": p}
        )

    def stream_terminated(self, qid: str, exception: str | None, run_id: str = "run-1") -> EventLogBuilder:
        return self.add(
            {
                "Event": "org.apache.spark.sql.streaming.StreamingQueryListener$QueryTerminatedEvent",
                "id": qid,
                "runId": run_id,
                "exception": exception,
                "errorClassOnException": None,
            }
        )

    def end(self, at: int = 20000) -> EventLogBuilder:
        return self.add({"Event": "SparkListenerApplicationEnd", "Timestamp": self.at(at)})

    # ------------------------------------------------------------------ outputs
    def lines(self) -> list[bytes]:
        return [json.dumps(e).encode() for e in self.events]

    def write(self, path: Path, *, gz: bool | None = None) -> Path:
        data = "\n".join(json.dumps(e) for e in self.events) + "\n"
        if gz if gz is not None else path.suffix == ".gz":
            path.write_bytes(gzip.compress(data.encode(), mtime=0))
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def model(self, config: ForensicsConfig | None = None, **opts: Any) -> ExecutionModel:
        cfg = config or ForensicsConfig()
        p = ForensicEventLogParser(ParserOptions(limits=cfg.limits, **opts))
        m = p.parse(self.lines(), ParseDiagnostics())
        m.source = "synthetic"
        return m


def make_inputs(
    b: EventLogBuilder | ExecutionModel | None = None,
    *,
    logs: dict[str, str] | None = None,
    gc: dict[str, str] | None = None,
    platform: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> InvestigationInputs:
    model = b.model() if isinstance(b, EventLogBuilder) else (b or ExecutionModel())
    inp = InvestigationInputs(model=model, has_event_source=b is not None)
    for name, text in (logs or {}).items():
        inp.logs.extend(LogParser().parse_text(text, name=name))
    for name, text in (gc or {}).items():
        g = GCLogParser().parse_text(text, name=name)
        inp.gc_logs.append(g)
        inp.gc_log_roles[name] = extra.pop(f"gc_role:{name}", "executor:1")
    if platform is not None:
        pe = PlatformEvidence()
        pe.load_generic(platform)
        inp.platform = pe
    for k, v in extra.items():
        setattr(inp, k, v)
    return inp


def make_context(
    inp: InvestigationInputs, config: ForensicsConfig | None = None, params: dict[str, Any] | None = None
) -> RuleContext:
    store = EvidenceStore("INV-test")
    collect_from_model(inp.model, store)
    return RuleContext(inp, store, config or ForensicsConfig(), params=params or {})


def simple_app(
    *,
    conf: dict[str, str] | None = None,
    tasks: int = 4,
    executors: int = 2,
    ok: bool = True,
    ended: bool = True,
    failure_text: str | None = None,
    failing_partition: int | None = None,
    attempts: int = 4,
) -> EventLogBuilder:
    """One job, one stage; optionally one partition failing ``attempts`` times with ``failure_text``."""
    b = EventLogBuilder(conf=conf)
    for i in range(1, executors + 1):
        b.executor(str(i), host=f"node-{i}")
    b.job(0, [0], at=1500)
    b.stage(0, n=tasks, at=2000)
    tid = 0
    for p in range(tasks):
        if failure_text is not None and p == (failing_partition if failing_partition is not None else 0):
            for a in range(attempts):
                ex = str(1 + (a % executors))
                b.task(
                    0,
                    tid,
                    index=p,
                    attempt=a,
                    executor=ex,
                    host=f"node-{ex}",
                    launch=2100 + a * 1500,
                    duration=1000,
                    end=exception_failure(failure_text),
                )
                tid += 1
            if ok:
                b.task(0, tid, index=p, attempt=attempts, launch=2100 + attempts * 1500)
                tid += 1
            continue
        ex = str(1 + (p % executors))
        b.task(0, tid, index=p, executor=ex, host=f"node-{ex}")
        tid += 1
    fail_msg = None
    if failure_text is not None and not ok:
        fail_msg = (
            f"Job aborted due to stage failure: Task 0 in stage 0.0 failed {attempts} times, most recent failure: "
            f"Lost task 0.{attempts - 1} in stage 0.0 (TID {attempts - 1}) (node-1 executor 1): {failure_text}"
        )
    b.stage_end(0, n=tasks, at=12000, failure=fail_msg)
    b.job_end(0, at=12100, ok=fail_msg is None, message=fail_msg or "")
    if ended:
        b.end(15000)
    return b


def rest_transport() -> httpx.MockTransport:
    """Serves the recorded Spark 4.0.5 REST snapshot (GET only)."""
    base = Path(__file__).parent / "fixtures" / "rest" / "4.0.5"
    app_id = (base / "APP_ID").read_text().strip()
    files = {
        f"/api/v1/applications/{app_id}": "application.json",
        f"/api/v1/applications/{app_id}/environment": "environment.json",
        f"/api/v1/applications/{app_id}/jobs": "jobs.json",
        f"/api/v1/applications/{app_id}/stages": "stages.json",
        f"/api/v1/applications/{app_id}/allexecutors": "allexecutors.json",
        f"/api/v1/applications/{app_id}/sql": "sql.json",
    }

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        path = req.url.path
        if path in files:
            return httpx.Response(200, text=(base / files[path]).read_text(encoding="utf-8"))
        if "/taskList" in path:
            sid, att = path.split("/stages/")[1].split("/")[:2]
            f = base / f"tasks-{sid}-{att}.json"
            return httpx.Response(200, text=f.read_text(encoding="utf-8") if f.exists() else "[]")
        return httpx.Response(404)

    return httpx.MockTransport(handler)
