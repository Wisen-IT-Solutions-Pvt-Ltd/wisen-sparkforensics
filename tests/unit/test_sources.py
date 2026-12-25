from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXTURES

from builders import rest_transport
from wisen_sparkforensics.exceptions import EvidenceSourceError
from wisen_sparkforensics.sources import (
    GCLogParser,
    LogParser,
    PlatformEvidence,
    SparkRestClient,
    exit_codes_in,
    load_progress,
    model_from_rest,
)
from wisen_sparkforensics.sources.logs import role_from_name
from wisen_sparkforensics.sources.platform import detect_platform

LOG = """24/12/24 10:00:00 INFO Executor: Running task 0.0 in stage 1.0 (TID 7)
24/12/24 10:00:03 ERROR Executor: Exception in task 0.0 in stage 1.0 (TID 7)
java.lang.OutOfMemoryError: Java heap space
\tat java.util.Arrays.copyOf(Arrays.java:3236)
24/12/24 10:00:04 WARN YarnAllocator: Container killed by YARN for exceeding physical memory limits.
24/12/24 10:00:04 INFO Foo: ordinary line
24/12/24 10:00:05 INFO CoarseGrainedExecutorBackend: RECEIVED SIGNAL TERM
{"ts":"2026-12-24T10:00:06.000Z","level":"ERROR","msg":"Lost executor 3 on host1: Container killed","logger":"YarnScheduler","context":{"executor_id":"3"},"exception":{"class":"java.io.IOException","msg":"boom","stacktrace":[{"class":"a.B","method":"c","file":"B.java","line":3}]}}
"""


def test_log_parser_levels_signals_and_anchors() -> None:
    [src] = LogParser().parse_text(LOG, name="executor-3-stderr")
    assert src.role == "executor:3"
    assert src.anchors == [(7, src.anchors[0][1], "start")]
    sigs = {s for r in src.records for s in r.signals}
    assert {"oom", "container-memory", "sigterm", "lost-executor"} <= sigs
    oom = next(r for r in src.records if "oom" in r.signals)
    assert "Arrays.copyOf" in oom.stack
    assert not any(r.message == "ordinary line" for r in src.records)
    js = next(r for r in src.records if r.logger == "YarnScheduler")
    assert js.structured == {"executor_id": "3"} and "java.io.IOException" in js.stack


def test_log_parser_yarn_aggregated_sections() -> None:
    text = (
        "Container: container_1700000000000_0001_01_000001 on host1_8041\nLogType:stderr\nLog Contents:\n"
        "24/12/24 10:00:00 ERROR ApplicationMaster: User class threw exception\n"
        "Container: container_1700000000000_0001_01_000002 on host2_8041\nLogType:stderr\nLog Contents:\n"
        "24/12/24 10:00:01 ERROR Executor: Exception in task\n"
    )
    srcs = LogParser().parse_text(text, name="yarn-logs.txt")
    roles = [s.role for s in srcs if s.lines]
    assert roles == ["driver", "container:000002"]


def test_log_parser_limits_and_redaction() -> None:
    text = "\n".join(f"24/12/24 10:00:{i % 60:02d} ERROR X: password=hunter{i}" for i in range(50))
    [src] = LogParser(max_records=10).parse_text(text, name="app.log")
    assert len(src.records) == 10 and src.limit_reached
    assert all("hunter" not in r.message for r in src.records)


def test_role_from_name() -> None:
    assert role_from_name("spark-exec-12.log") == "executor:12"
    assert role_from_name("driver-stderr.txt") == "driver"
    assert role_from_name("random.txt") == "application"


JDK8_PARALLEL = "\n".join(
    [
        "2026-12-24T10:00:00.123+0000: 12.345: [GC (Allocation Failure) [PSYoungGen: 524800K->87035K(611840K)] 524800K->87043K(2010112K), 0.0573190 secs] [Times: user=0.18 sys=0.03, real=0.06 secs]",
        "2026-12-24T10:00:10.123+0000: 22.345: [Full GC (Ergonomics) [PSYoungGen: 87035K->0K(611840K)] [ParOldGen: 1800000K->1790000K(1900000K)] 1887035K->1790000K(2511840K), [Metaspace: 3000K->3000K(1056768K)], 3.4567 secs] [Times: user=10.1 sys=0.1, real=3.46 secs]",
    ]
)
G1_UNIFIED = "\n".join(
    [
        "[2026-12-24T10:00:00.100+0000][0.012s][info][gc] Using G1",
        "[2026-12-24T10:00:01.000+0000][1.000s][info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 512M->128M(2048M) 12.345ms",
        "[2026-12-24T10:00:07.000+0000][7.000s][info][gc] GC(3) Pause Full (G1 Compaction Pause) 2040M->1990M(2048M) 2345.678ms",
        "garbage line",
    ]
)
CMS = "2026-12-24T10:00:00.000+0000: 5.000: [GC (Allocation Failure) [ParNew: 100K->10K(200K), 0.01 secs] 1000K->900K(2000K), 0.0200 secs]\n (concurrent mode failure): 1000K->990K(1000K), 1.0 secs]"


@pytest.mark.parametrize(
    "text,fmt,collector,full", [(JDK8_PARALLEL, "jdk8", "Parallel", 1), (G1_UNIFIED, "unified", "G1", 1)]
)
def test_gc_formats(text: str, fmt: str, collector: str, full: int) -> None:
    g = GCLogParser().parse_text(text)
    assert g.format == fmt and g.collector == collector and g.full_gcs == full
    assert g.longest[0].kind == "full" and g.window_s and g.gc_time_fraction is not None


def test_gc_cms_failure_and_unmatched() -> None:
    g = GCLogParser().parse_text(CMS)
    assert g.flags.get("concurrent-failure") == 1
    g2 = GCLogParser().parse_text(G1_UNIFIED)
    assert g2.unmatched_lines == 1


K8S_EVENTS = {
    "kind": "EventList",
    "items": [
        {
            "involvedObject": {"kind": "Pod", "name": "job-exec-4"},
            "reason": "OOMKilled",
            "message": "container killed",
            "lastTimestamp": "2026-12-24T10:00:00Z",
            "count": 2,
        },
        {
            "involvedObject": {"kind": "Pod", "name": "job-exec-5"},
            "reason": "Killing",
            "message": "Preempting pod for higher priority",
            "lastTimestamp": "2026-12-24T10:01:00Z",
        },
    ],
}
K8S_PODS = {
    "kind": "PodList",
    "items": [
        {
            "metadata": {"name": "job-exec-4", "labels": {"spark-exec-id": "4", "spark-role": "executor"}},
            "spec": {"nodeName": "n1"},
            "status": {
                "containerStatuses": [
                    {
                        "name": "spark",
                        "restartCount": 0,
                        "lastState": {
                            "terminated": {"reason": "OOMKilled", "exitCode": 137, "finishedAt": "2026-12-24T10:00:00Z"}
                        },
                    }
                ]
            },
        },
        {
            "metadata": {"name": "job-exec-6", "labels": {}},
            "spec": {"nodeName": "n2"},
            "status": {"reason": "Evicted", "message": "low on memory"},
        },
    ],
}


def test_platform_kubernetes(tmp_path: Path) -> None:
    pe = PlatformEvidence()
    (tmp_path / "ev.json").write_text(json.dumps(K8S_EVENTS))
    (tmp_path / "pods.json").write_text(json.dumps(K8S_PODS))
    assert pe.load(tmp_path / "ev.json") == "kubernetes-events"
    assert pe.load(tmp_path / "pods.json") == "kubernetes-pods"
    kinds = {(e.kind, e.executor_id) for e in pe.events}
    assert ("oom-killed", "4") in kinds and ("preempted", "5") in kinds and ("evicted", "6") in kinds
    assert any(e.exit_code == 137 for e in pe.events)


def test_platform_yarn_databricks_emr_dataproc_generic(tmp_path: Path) -> None:
    docs = {
        "yarn.json": {
            "app": {
                "id": "application_1",
                "state": "FINISHED",
                "finalStatus": "FAILED",
                "finishedTime": 1,
                "diagnostics": "Container exited with exit code: -104 ... Exit status: -102",
            }
        },
        "db.json": {
            "events": [
                {"cluster_id": "c1", "timestamp": 1, "type": "NODES_LOST", "details": {"cause": "lost"}},
                {
                    "cluster_id": "c1",
                    "timestamp": 2,
                    "type": "TERMINATING",
                    "details": {"reason": {"code": "SPOT_INSTANCE_TERMINATION"}},
                },
            ]
        },
        "emr.json": {
            "Cluster": {
                "Id": "j-1",
                "Status": {"StateChangeReason": {"Code": "INSTANCE_FAILURE", "Message": "lost"}, "Timeline": {}},
            }
        },
        "dp.json": {
            "clusterName": "dp",
            "status": {"state": "ERROR", "detail": "boom", "stateStartTime": "2026-12-24T10:00:00Z"},
        },
    }
    pe = PlatformEvidence()
    for name, doc in docs.items():
        (tmp_path / name).write_text(json.dumps(doc))
        pe.load(tmp_path / name)
    (tmp_path / "g.jsonl").write_text(
        '{"kind": "cpu-throttling", "message": "throttled", "time": "2026-12-24T10:00:00Z", "executor_id": 2}\n'
    )
    pe.load(tmp_path / "g.jsonl")
    kinds = {e.kind for e in pe.events}
    assert {"yarn-pmem", "yarn-preempted", "node-lost", "preempted", "error", "cpu-throttling"} <= kinds
    assert detect_platform([1, 2]) == "generic"
    assert exit_codes_in("Exit status: -100. exit code 137") == [-100, 137]


def test_rest_model_from_real_snapshot() -> None:
    app_id = (FIXTURES / "rest" / "4.0.5" / "APP_ID").read_text().strip()
    client = SparkRestClient("http://localhost:4050", transport=rest_transport())
    m = model_from_rest(client, app_id)
    assert m.app.spark_version == "4.0.5" and m.failed_jobs and m.failed_stages
    assert any("ValueError" in (t.stack_trace or "") for t in m.task_failures)
    assert m.environment.spark_properties.get("spark.master", "").startswith("local")


def test_rest_rejects_bad_scheme_and_missing_app() -> None:
    with pytest.raises(EvidenceSourceError):
        SparkRestClient("file:///etc")
    with pytest.raises(EvidenceSourceError):
        model_from_rest(SparkRestClient("http://x", transport=rest_transport()), "app-missing")


def test_streaming_progress_formats(tmp_path: Path) -> None:
    rec = {
        "id": "q",
        "runId": "r",
        "name": "n",
        "timestamp": "2026-12-24T10:00:00.000Z",
        "batchId": 1,
        "numInputRows": 5,
        "durationMs": {"triggerExecution": 10},
        "sources": [],
        "sink": {"description": "x"},
    }
    (tmp_path / "a.json").write_text(json.dumps([rec, {**rec, "batchId": 2}]))
    (tmp_path / "b.jsonl").write_text(
        json.dumps(rec) + "\n" + json.dumps({"Event": "x.QueryTerminatedEvent", "id": "q", "exception": "boom"}) + "\n"
    )
    assert len(load_progress(tmp_path / "a.json")[0].progress) == 2
    q = load_progress(tmp_path / "b.jsonl")[0]
    assert q.exception == "boom" and q.progress[0].timestamp_ms
