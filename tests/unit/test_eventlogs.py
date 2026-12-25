from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from conftest import FIXTURES

from builders import EventLogBuilder, exception_failure, simple_app
from wisen_sparkforensics.config import ForensicsConfig, Limits
from wisen_sparkforensics.eventlogs import TaskIndex, discover, iter_lines, load_event_logs, parse_source
from wisen_sparkforensics.eventlogs.codecs import codec_for
from wisen_sparkforensics.eventlogs.parser import ForensicEventLogParser, ParserOptions
from wisen_sparkforensics.exceptions import EventLogError
from wisen_sparkforensics.models.execution import ParseDiagnostics

REAL = FIXTURES / "eventlogs" / "4.0.5"


@pytest.mark.parametrize("path", sorted(REAL.glob("*.jsonl.gz")), ids=lambda p: p.stem)
def test_real_logs_parse_cleanly(path: Path) -> None:
    m = load_event_logs(path)[0]
    d = m.diagnostics
    assert m.app.app_id and m.app.spark_version == "4.0.5"
    assert d.malformed_lines == 0
    assert not d.unknown_events, d.unknown_events
    assert m.app.ended
    assert m.environment.spark_properties.get("spark.master", "").startswith("local")


def test_real_udf_failure_details() -> None:
    m = load_event_logs(REAL / "udf-failure.jsonl.gz")[0]
    assert m.failed_jobs and m.failed_stages
    fails = [t for t in m.task_failures if t.status == "FAILED"]
    assert len(fails) == 4  # spark.task.maxFailures attempts of the same partition (local[2,4])
    assert len({t.index for t in fails}) == 1
    assert all("ValueError" in (t.stack_trace or "") for t in fails)
    st = m.failed_stages[0]
    assert st.max_attempts_of_one_partition == 4
    assert st.failure_reasons == {"ExceptionFailure": 4}


def test_streaming_events_parsed() -> None:
    m = load_event_logs(REAL / "streaming-failure.jsonl.gz")[0]
    q = m.streaming[0]
    assert q.exception and "downstream warehouse rejected the batch" in q.exception
    assert q.progress


@pytest.mark.parametrize("sub", ["codec-zstd-rolling", "codec-lz4", "codec-snappy"])
def test_codecs_and_rolling(sub: str) -> None:
    pytest.importorskip("cramjam") if sub != "codec-zstd-rolling" else None
    srcs = discover(REAL / "codecs" / sub)
    m = parse_source(srcs[0])
    assert m.jobs and m.stages
    assert m.diagnostics.codec in ("zstd", "lz4", "snappy")
    if sub == "codec-zstd-rolling":
        assert srcs[0].rolling and m.diagnostics.rolling


def test_codec_detection() -> None:
    assert codec_for("app-1.lz4.inprogress") == "lz4"
    assert codec_for("events_1_app.zstd") == "zstd"
    assert codec_for("app.json") is None


def test_malformed_and_truncated_lines(tmp_path: Path) -> None:
    b = simple_app()
    p = tmp_path / "app.json"
    text = "\n".join(json.dumps(e) for e in b.events) + "\n{not json}\n" + json.dumps(b.events[0])[:30]
    p.write_text(text, encoding="utf-8")
    m = load_event_logs(p)[0]
    assert m.diagnostics.malformed_lines == 2
    assert m.diagnostics.truncated_final_line
    assert m.jobs


def test_unknown_events_preserved_and_redacted() -> None:
    b = simple_app().add({"Event": "com.vendor.NewEvent", "password": "hunter2", "note": "token=abc123456"})
    m = b.model()
    assert m.diagnostics.unknown_events == {"com.vendor.NewEvent": 1}
    sample = m.diagnostics.unknown_event_samples["com.vendor.NewEvent"]
    assert sample["password"] != "hunter2" and "abc123456" not in sample["note"]


def test_unknown_fields_on_known_events_recorded() -> None:
    b = simple_app()
    for e in b.events:
        if e["Event"] == "SparkListenerTaskEnd":
            e["Future Field"] = 1
    assert "Future Field" in b.model().diagnostics.unknown_fields["SparkListenerTaskEnd"]


def test_limits_max_events_and_failure_cap() -> None:
    b = simple_app(failure_text="java.lang.RuntimeException: x", attempts=4)
    m = b.model(ForensicsConfig(limits=Limits(max_events=12)))
    assert m.diagnostics.limit_reached
    m2 = b.model(ForensicsConfig(limits=Limits(max_task_failures=2)))
    assert len([t for t in m2.task_failures if t.status == "FAILED"]) == 2
    assert m2.diagnostics.task_failures_dropped == 2
    assert m2.stages[0].failed == 4  # counters stay exact


def test_byte_budget_stops_reading(tmp_path: Path) -> None:
    p = simple_app().write(tmp_path / "a.json")
    src = discover(p)[0]
    d = ParseDiagnostics()
    lines = list(iter_lines(src, d, max_bytes=500, max_line_bytes=10**6))
    assert d.limit_reached and len(lines) < 5


def test_oversized_line_skipped(tmp_path: Path) -> None:
    b = simple_app()
    b.add({"Event": "SparkListenerJobStart", "Job ID": 99, "Stage IDs": [], "Properties": {"x": "y" * 5000}})
    p = b.write(tmp_path / "a.json")
    d = ParseDiagnostics()
    list(iter_lines(discover(p)[0], d, max_bytes=10**9, max_line_bytes=2000))
    assert d.malformed_lines == 1


def test_gzip_and_in_progress(tmp_path: Path) -> None:
    b = EventLogBuilder()
    b.executor("1").job(0, [0], at=1000).stage(0, at=2000)
    p = tmp_path / "application_1_0001.inprogress"
    p.write_text("\n".join(json.dumps(e) for e in b.events), encoding="utf-8")
    m = load_event_logs(p)[0]
    assert m.app.in_progress and not m.app.ended
    g = tmp_path / "a.json.gz"
    g.write_bytes(gzip.compress(b"\n".join(b.lines())))
    assert load_event_logs(g)[0].jobs


def test_directory_of_logs(tmp_path: Path) -> None:
    simple_app().write(tmp_path / "app-1.json")
    simple_app().write(tmp_path / "app-2.json")
    (tmp_path / ".hidden").write_text("x")
    assert len(discover(tmp_path)) == 2
    with pytest.raises(EventLogError):
        discover(tmp_path / "missing")


def test_task_index_disk_backed(tmp_path: Path) -> None:
    b = simple_app(failure_text="java.lang.RuntimeException: x", attempts=2)
    with TaskIndex(tmp_path / "tasks.db", batch_size=2) as idx:
        ForensicEventLogParser(ParserOptions(task_index=idx)).parse(b.lines())
        rows = idx.query(status="FAILED")
        assert len(rows) == 2 and all(r["reason"] == "ExceptionFailure" for r in rows)
        assert len(list(idx.iter_all())) == idx.rows


def test_focus_task_kept_even_when_successful() -> None:
    b = simple_app()
    m = ForensicEventLogParser(ParserOptions(focus_task_ids=frozenset({2}))).parse(b.lines())
    assert [t.task_id for t in m.task_failures] == [2]
    assert m.task_failures[0].status == "SUCCESS"


def test_executor_lifecycle_and_peaks() -> None:
    b = EventLogBuilder()
    b.executor("1", host="h1")
    b.job(0, [0], at=1000).stage(0, at=2000)
    b.task(0, 0, exec_metrics={"JVMHeapMemory": 123.0})
    b.task(0, 1, end=exception_failure("java.lang.RuntimeException: x"), exec_metrics={"JVMHeapMemory": 456.0})
    b.remove_executor("1", "lost", at=5000).end(6000)
    m = b.model()
    ex = m.executor("1")
    assert ex is not None and ex.host == "h1" and ex.removed_reason == "lost"
    assert ex.peak_metrics["JVMHeapMemory"] == 456.0
    assert ex.tasks_failed == 1


def test_distribution_and_slowest() -> None:
    b = EventLogBuilder()
    b.executor("1").job(0, [0], at=1000).stage(0, n=30, at=2000)
    for i in range(30):
        b.task(0, i, duration=1000 + i * 100)
    m = b.model()
    st = m.stages[0]
    assert st.duration.count == 30 and st.duration.maximum == 3900
    assert st.slowest[0].duration_ms == 3900 and len(st.slowest) == 20
    assert 0 <= (st.duration.gini or 0) < 1
