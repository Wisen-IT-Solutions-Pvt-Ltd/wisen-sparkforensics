"""Write synthetic incident fixtures (event logs, logs, GC logs, platform exports, progress files).

Each scenario is a failure local Spark cannot or should not produce (lost executors, container
memory kills, preemption, node loss). The event shapes follow Spark's JsonProtocol; the
platform exports follow the Kubernetes and YARN API formats. ``expected.json`` labels what an
investigation should and should not conclude; ``tools/evaluate_accuracy.py`` scores against it.

    python tests/fixtures/generate_synthetic.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

from builders import (  # noqa: E402
    GB,
    MB,
    T0,
    EventLogBuilder,
    exception_failure,
    executor_lost,
    fetch_failed,
    metrics,
)

OUT = HERE / "synthetic"


def iso(ms: int, sep: str = "T") -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime(f"%Y-%m-%d{sep}%H:%M:%S.%f")[:-3]


def log4j(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%y/%m/%d %H:%M:%S")


def base(name: str, **kw: object) -> EventLogBuilder:
    b = EventLogBuilder(app_id=f"application_1798000000000_{abs(hash(name)) % 10000:04d}", name=name, **kw)  # type: ignore[arg-type]
    return b


def container_memory_kill() -> dict[str, object]:
    reason = (
        "Container killed by YARN for exceeding physical memory limits. 9.4 GB of 9 GB physical memory used. "
        "Consider boosting spark.executor.memoryOverhead."
    )
    b = base(
        "orders-enrichment",
        conf={
            "spark.executor.memory": "8g",
            "spark.executor.memoryOverhead": "1g",
            "spark.executor.cores": "4",
            "spark.executor.pyspark.memory": "0",
        },
    )
    for i in range(1, 5):
        b.executor(str(i), host=f"ip-10-0-0-{i}")
    b.job(0, [0, 1], at=1500, desc="saveAsTable at enrich.py:88")
    b.stage(0, n=16, at=2000, name="mapPartitions at enrich.py:61")
    em = {"JVMHeapMemory": 5.5 * GB, "ProcessTreeJVMRSSMemory": 7.8 * GB, "ProcessTreePythonRSSMemory": 1.5 * GB}
    tid = 0
    for p in range(16):
        ex = str(1 + p % 4)
        if p in (1, 2):
            b.task(
                0,
                tid,
                index=p,
                executor=ex,
                host=f"ip-10-0-0-{ex}",
                launch=2100,
                duration=40000,
                end=executor_lost(ex, reason),
                exec_metrics=em,
            )
            tid += 1
            b.task(
                0,
                tid,
                index=p,
                attempt=1,
                executor="4",
                host="ip-10-0-0-4",
                launch=60000,
                duration=30000,
                exec_metrics=em,
            )
        else:
            b.task(
                0,
                tid,
                index=p,
                executor=ex,
                host=f"ip-10-0-0-{ex}",
                launch=2100,
                duration=30000,
                exec_metrics=em,
                m=metrics(run=29000, gc=900, shuffle_write=300 * MB),
            )
        tid += 1
    b.remove_executor("2", reason, at=42200)
    b.remove_executor("3", reason, at=42300)
    b.stage_end(0, n=16, at=95000, name="mapPartitions at enrich.py:61")
    b.stage(1, n=8, parents=[0], at=95100, name="saveAsTable at enrich.py:88")
    b.task(
        1,
        100,
        index=0,
        executor="4",
        host="ip-10-0-0-4",
        launch=95200,
        duration=500,
        end=fetch_failed("2", "ip-10-0-0-2", shuffle=0),
    )
    b.stage_end(
        1,
        n=8,
        at=96000,
        parents=[0],
        sub=95100,
        failure="org.apache.spark.shuffle.FetchFailedException: Failed to connect to ip-10-0-0-2/10.0.0.2:7337",
    )
    b.stage(0, attempt=1, n=2, at=96100, name="mapPartitions at enrich.py:61")
    b.task(0, 200, index=1, stage_attempt=1, executor="4", host="ip-10-0-0-4", launch=96200, duration=30000)
    b.stage_end(0, attempt=1, n=2, at=127000, sub=96100, name="mapPartitions at enrich.py:61")
    b.stage(1, attempt=1, n=8, parents=[0], at=127100, name="saveAsTable at enrich.py:88")
    for i in range(8):
        b.task(1, 300 + i, index=i, stage_attempt=1, executor="4", host="ip-10-0-0-4", launch=127200, duration=4000)
    b.stage_end(1, attempt=1, n=8, at=140000, parents=[0], sub=127100, name="saveAsTable at enrich.py:88")
    b.job_end(0, at=140100)
    b.end(141000)
    yarn = {
        "app": {
            "id": b.app_id,
            "state": "FINISHED",
            "finalStatus": "SUCCEEDED",
            "queue": "etl",
            "finishedTime": b.at(141000),
            "diagnostics": "Container container_1_0002 exited with exit code: -104. " + reason,
        }
    }
    return {
        "eventlog": b,
        "platform": {"yarn-app.json": yarn},
        "expected": {
            "top": ["container-memory-limit"],
            "present": ["fetch-failure-after-loss"],
            "absent": ["data-skew", "executor-heap-oom", "shuffle-fetch-failure"],
        },
    }


def preemption() -> dict[str, object]:
    b = base("nightly-aggregates", conf={"spark.master": "k8s://https://k8s:6443", "spark.kubernetes.namespace": "etl"})
    for i in range(1, 4):
        b.executor(str(i), host=f"node-pool-spot-{i}")
    b.job(0, [0], at=1500)
    b.stage(0, n=12, at=2000)
    for p in range(12):
        ex = str(1 + p % 3)
        if ex == "2" and p < 3:
            b.task(
                0,
                p,
                index=p,
                executor="2",
                host="node-pool-spot-2",
                launch=2100,
                duration=20000,
                end=executor_lost(
                    "2", "The executor with id 2 exited with exit code 143(SIGTERM, possible preemption)."
                ),
            )
            b.task(0, 50 + p, index=p, attempt=1, executor="1", host="node-pool-spot-1", launch=30000, duration=15000)
        else:
            b.task(0, p, index=p, executor=ex, host=f"node-pool-spot-{ex}", launch=2100, duration=15000)
    b.remove_executor("2", "The executor with id 2 exited with exit code 143(SIGTERM, possible preemption).", at=22500)
    b.stage_end(0, n=12, at=50000)
    b.job_end(0, at=50100)
    b.end(51000)
    events = {
        "kind": "EventList",
        "items": [
            {
                "involvedObject": {"kind": "Node", "name": "node-pool-spot-2"},
                "reason": "Preempting",
                "type": "Warning",
                "message": "Spot instance node-pool-spot-2 is being reclaimed by the provider",
                "lastTimestamp": iso(b.at(21000)) + "Z",
                "source": {"host": "node-pool-spot-2"},
                "count": 1,
            },
            {
                "involvedObject": {"kind": "Pod", "name": "nightly-aggregates-exec-2", "namespace": "etl"},
                "reason": "Killing",
                "type": "Normal",
                "message": "Stopping container spark-kubernetes-executor",
                "lastTimestamp": iso(b.at(21500)) + "Z",
                "count": 1,
            },
        ],
    }
    return {
        "eventlog": b,
        "platform": {"k8s-events.json": events},
        "expected": {"top": ["executor-preemption"], "absent": ["executor-heap-oom", "container-memory-limit"]},
    }


def heartbeat_gc() -> dict[str, object]:
    b = base("customer-360")
    for i in range(1, 4):
        b.executor(str(i), host=f"worker-{i}")
    b.job(0, [0], at=1500)
    b.stage(0, n=9, at=2000)
    for p in range(9):
        ex = str(1 + p % 3)
        if ex == "3":
            b.task(
                0,
                p,
                index=p,
                executor="3",
                host="worker-3",
                launch=2100,
                duration=150000,
                m=metrics(run=150000, gc=110000),
                end=executor_lost("3", "Executor heartbeat timed out after 128733 ms"),
            )
            b.task(0, 40 + p, index=p, attempt=1, executor="1", host="worker-1", launch=160000, duration=20000)
        else:
            b.task(
                0,
                p,
                index=p,
                executor=ex,
                host=f"worker-{ex}",
                launch=2100,
                duration=20000,
                m=metrics(run=19000, gc=300),
            )
    b.remove_executor("3", "Executor heartbeat timed out after 128733 ms", at=152500)
    b.stage_end(0, n=9, at=190000)
    b.job_end(0, at=190100)
    b.end(191000)
    gc = [f"[{iso(b.at(1000))}+0000][0.010s][info][gc] Using G1"]
    for i in range(6):
        t = b.at(30000 + i * 18000)
        gc.append(
            f"[{iso(t)}+0000][{30 + i * 18}.000s][info][gc] GC({i}) Pause Full (G1 Compaction Pause) 7990M->7950M(8192M) {15000 + i * 2000}.000ms"
        )
    driver = "\n".join(
        [
            f"{log4j(b.at(152400))} WARN HeartbeatReceiver: Removing executor 3 with no recent heartbeats: 128733 ms exceeds timeout 120000 ms",
            f"{log4j(b.at(152450))} ERROR TaskSchedulerImpl: Lost executor 3 on worker-3: Executor heartbeat timed out after 128733 ms",
        ]
    )
    return {
        "eventlog": b,
        "gc": {"executor-3-gc.log": "\n".join(gc)},
        "logs": {"driver.log": driver},
        "expected": {
            "top": ["executor-heartbeat-timeout", "gc-pressure", "executor-gc-overhead"],
            "present": ["gc-pressure"],
            "absent": ["executor-preemption", "data-skew"],
        },
    }


def decommission_contradiction() -> dict[str, object]:
    b = base(
        "hourly-sessions", conf={"spark.decommission.enabled": "true", "spark.storage.decommission.enabled": "true"}
    )
    for i in range(1, 4):
        b.executor(str(i), host=f"n{i}")
    b.job(0, [0], at=1500)
    b.stage(0, n=6, at=2000)
    for p in range(6):
        ex = str(1 + p % 3)
        b.task(0, p, index=p, executor=ex, host=f"n{ex}", launch=2100, duration=5000)
    b.stage_end(0, n=6, at=9000)
    b.job_end(0, at=9100)
    b.remove_executor("2", "Executor decommission: Executor 2 is decommissioned.", at=9500)
    b.remove_executor("3", "Executor decommission: Executor 3 is decommissioned.", at=9600)
    b.end(12000)
    return {
        "eventlog": b,
        "expected": {"status": ["no-incident"], "absent": ["executor-loss", "executor-killed-sigkill"]},
    }


def retry_storm_dependency() -> dict[str, object]:
    text = "java.lang.NoSuchMethodError: 'void com.google.common.base.Preconditions.checkArgument(boolean, java.lang.String, java.lang.Object)'\n\tat org.apache.hadoop.conf.Configuration.set(Configuration.java:1357)"
    b = base("ingest-raw")
    b.classpath(["guava-14.0.1.jar", "guava-32.1.3-jre.jar"])
    for i in range(1, 4):
        b.executor(str(i), host=f"h{i}")
    b.job(0, [0], at=1500)
    b.stage(0, n=8, at=2000)
    tid = 0
    for a in range(4):
        for p in range(8):
            ex = str(1 + (p + a) % 3)
            b.task(
                0,
                tid,
                index=p,
                attempt=a,
                executor=ex,
                host=f"h{ex}",
                launch=2100 + a * 1500 + p * 10,
                duration=400,
                end=exception_failure(text),
            )
            tid += 1
    msg = f"Job aborted due to stage failure: Task 0 in stage 0.0 failed 4 times, most recent failure: Lost task 0.3 in stage 0.0 (TID 24) (h1 executor 1): {text}"
    b.stage_end(0, n=8, at=9000, failure=msg)
    b.job_end(0, at=9100, ok=False, message=msg)
    b.end(10000)
    return {
        "eventlog": b,
        "expected": {
            "top": ["binary-incompatibility"],
            "present": ["jar-conflict"],
            "absent": ["host-level-failure", "data-skew"],
        },
    }


def incomplete_driver_death() -> dict[str, object]:
    b = base("monthly-close", conf={"spark.driver.memory": "2g", "spark.driver.maxResultSize": "0"})
    b.executor("1", host="w1")
    b.job(0, [0], at=1500, desc="toPandas at close.py:120")
    b.stage(0, n=4, at=2000)
    for p in range(4):
        b.task(0, p, index=p, launch=2100, duration=8000, m=metrics(result=700 * MB))
    b.stage_end(0, n=4, at=12000)
    driver = "\n".join(
        [
            f"{log4j(b.at(12500))} ERROR Utils: Uncaught exception in thread task-result-getter-0",
            "java.lang.OutOfMemoryError: Java heap space",
            "\tat java.util.Arrays.copyOf(Arrays.java:3236)",
            "\tat org.apache.spark.scheduler.TaskResultGetter$$anon$3.run(TaskResultGetter.scala:97)",
        ]
    )
    user = (
        'Traceback (most recent call last):\n  File "/jobs/close.py", line 120, in main\n    pdf = df.toPandas()\n'
        "py4j.protocol.Py4JNetworkError: Answer from Java side is empty"
    )
    return {
        "eventlog": b,
        "logs": {"driver.log": driver},
        "stack_traces": [user],
        "expected": {"top": ["driver-oom"], "present": ["app-incomplete"], "absent": ["executor-heap-oom"]},
    }


def unknown_failure() -> dict[str, object]:
    text = "com.acme.platform.QuotaGatewayError: upstream returned code 7 (UNSPECIFIED)"
    b = base("vendor-sync")
    b.executor("1")
    b.job(0, [0], at=1500)
    b.stage(0, n=1, at=2000)
    b.task(0, 0, end=exception_failure(text))
    b.stage_end(0, n=1, at=4000, failure="Job aborted due to stage failure: Task 0 in stage 0.0 failed 1 times")
    b.job_end(0, at=4100, ok=False, message="aborted")
    b.end(5000)
    return {"eventlog": b, "expected": {"status": ["inconclusive"]}}


def streaming_lag() -> dict[str, object]:
    recs = []
    for i in range(20):
        recs.append(
            {
                "id": "6a0c-orders",
                "runId": "r1",
                "name": "orders-agg",
                "timestamp": iso(T0 + i * 10000) + "Z",
                "batchId": i,
                "numInputRows": 5000,
                "inputRowsPerSecond": 500.0,
                "processedRowsPerSecond": 180.0 - i,
                "durationMs": {
                    "triggerExecution": 9000 + i * 400,
                    "addBatch": 8500 + i * 400,
                    "getBatch": 10,
                    "latestOffset": 20,
                    "queryPlanning": 30,
                    "walCommit": 40,
                    "commitOffsets": 30,
                },
                "eventTime": {"watermark": "2026-12-24T09:00:00.000Z"},
                "stateOperators": [
                    {
                        "operatorName": "stateStoreSave",
                        "numRowsTotal": 10000 * (i + 1),
                        "numRowsUpdated": 5000,
                        "memoryUsedBytes": 1_000_000 * (i + 1),
                        "numRowsDroppedByWatermark": 0,
                    }
                ],
                "sources": [
                    {
                        "description": "KafkaV2[Subscribe[orders]]",
                        "startOffset": "{}",
                        "endOffset": "{}",
                        "latestOffset": "{}",
                        "numInputRows": 5000,
                        "metrics": {"maxOffsetsBehindLatest": str(20000 + i * 5000), "avgOffsetsBehindLatest": "15000"},
                    }
                ],
                "sink": {"description": "DeltaSink[s3://lake/orders_agg]", "numOutputRows": -1},
            }
        )
    return {
        "progress": recs,
        "expected": {
            "top": ["streaming-lag", "state-growth", "watermark-stagnation"],
            "present": ["streaming-lag", "state-growth", "watermark-stagnation"],
        },
    }


SCENARIOS = {
    "container-memory-kill": container_memory_kill,
    "preemption": preemption,
    "heartbeat-gc": heartbeat_gc,
    "decommission": decommission_contradiction,
    "retry-storm-dependency": retry_storm_dependency,
    "driver-death": incomplete_driver_death,
    "unknown-failure": unknown_failure,
    "streaming-lag": streaming_lag,
}


def main() -> None:
    expected: dict[str, object] = {}
    for name, fn in SCENARIOS.items():
        d = OUT / name
        d.mkdir(parents=True, exist_ok=True)
        sc = fn()
        files: dict[str, list[str]] = {}
        if "eventlog" in sc:
            sc["eventlog"].write(d / "eventlog.jsonl")  # type: ignore[union-attr]
            files["eventlog"] = ["eventlog.jsonl"]
        for kind in ("logs", "gc"):
            for fname, text in (sc.get(kind) or {}).items():  # type: ignore[union-attr]
                (d / fname).write_text(text + "\n", encoding="utf-8")
                files.setdefault(kind, []).append(fname)
        for fname, doc in (sc.get("platform") or {}).items():  # type: ignore[union-attr]
            (d / fname).write_text(json.dumps(doc, indent=1), encoding="utf-8")
            files.setdefault("platform", []).append(fname)
        if "progress" in sc:
            (d / "progress.jsonl").write_text("\n".join(json.dumps(r) for r in sc["progress"]) + "\n", encoding="utf-8")  # type: ignore[union-attr]
            files["progress"] = ["progress.jsonl"]
        for i, t in enumerate(sc.get("stack_traces") or []):  # type: ignore[union-attr]
            (d / f"stacktrace-{i}.txt").write_text(t, encoding="utf-8")
            files.setdefault("stack_traces", []).append(f"stacktrace-{i}.txt")
        expected[name] = {"files": files, **sc["expected"]}  # type: ignore[dict-item]
        print(f"wrote {d}")
    (OUT / "expected.json").write_text(json.dumps(expected, indent=1, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    main()
