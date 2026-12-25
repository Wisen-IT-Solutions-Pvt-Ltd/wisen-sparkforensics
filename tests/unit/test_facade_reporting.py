"""Public facade (focused investigators), console reporting and the utility layer."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import FIXTURES
from pydantic import BaseModel
from rich.console import Console

from builders import OOM_TRACE, rest_transport, simple_app
from wisen_sparkforensics import (
    EventLogInvestigator,
    ExceptionAnalyzer,
    ExecutionComparator,
    ExecutorInvestigator,
    MemoryForensics,
    SparkForensics,
    StageInvestigator,
    StreamingInvestigator,
    TaskInvestigator,
)
from wisen_sparkforensics.eventlogs import load_event_logs
from wisen_sparkforensics.exceptions import (
    EvidenceSourceError,
    InputTooLargeError,
    OptionalDependencyError,
    ProviderError,
    SparkForensicsError,
)
from wisen_sparkforensics.forensics import severity_at_least
from wisen_sparkforensics.models.common import Severity
from wisen_sparkforensics.reporting import console as rc
from wisen_sparkforensics.security.safe_io import (
    gunzip_limited,
    iter_json_records,
    load_json_limited,
    open_text_stream,
    read_bytes_limited,
    read_text_limited,
)
from wisen_sparkforensics.utils import stats, units
from wisen_sparkforensics.utils.logging import JsonFormatter, configure_logging, get_logger, log_event

SYN = FIXTURES / "synthetic"
REAL = FIXTURES / "eventlogs" / "4.0.5"


def _quiet() -> Console:
    return Console(file=io.StringIO(), width=140, color_system=None)


# ---------------------------------------------------------------------- focused investigators
def test_executor_investigator_report_views() -> None:
    d = SYN / "container-memory-kill"
    model = load_event_logs(d / "eventlog.jsonl")[0]
    removed = next(e for e in model.executors if e.removed_ms is not None)
    rep = ExecutorInvestigator(d / "eventlog.jsonl").investigate(removed.executor_id, platform=d / "yarn-app.json")
    assert rep.target == removed.executor_id and rep.data["removed_ms"] == removed.removed_ms
    assert rep.data["removal_kind"] is not None
    assert rep.findings(), "the removed executor must have findings"
    assert all(e.id in {x.id for x in rep.incident.evidence} for e in rep.evidence())
    assert rep.timeline().events, "the executor lane must not be empty"
    con = _quiet()
    assert "executor investigation" in rep.summary(console=con)
    assert rep.show_findings(console=con).strip()
    assert rep.show_timeline(console=con, limit=5).strip()
    assert rep.show_evidence(console=con, limit=5).strip()
    d2 = rep.to_dict()
    assert d2["scope"] == "executor" and d2["findings"]
    with pytest.raises(EvidenceSourceError):
        ExecutorInvestigator(d / "eventlog.jsonl").investigate("999")


def test_stage_and_task_investigators(tmp_path: Path) -> None:
    log = simple_app(failure_text=OOM_TRACE, ok=False).write(tmp_path / "app.json")
    model = load_event_logs(log)[0]
    failed = model.task_failures[0]
    st = StageInvestigator(log).investigate(failed.stage_id)
    assert st.data["attempts"] and st.target.startswith(f"{failed.stage_id}.")
    assert st.timeline() is not None and st.to_dict()["scope"] == "stage"
    tk = TaskInvestigator(event_log=log).investigate(failed.task_id)
    assert tk.data["task"]["task_id"] == failed.task_id and tk.data["attempts_of_partition"]
    assert tk.timeline() is not None
    out = tk.export(tmp_path / "task.json")
    assert json.loads(out.read_text(encoding="utf-8"))["id"] == tk.incident.id
    with pytest.raises(EvidenceSourceError):
        StageInvestigator(log).investigate(424242)
    with pytest.raises(EvidenceSourceError):
        TaskInvestigator(event_log=log).investigate(987654)
    with pytest.raises(EvidenceSourceError, match="need an event log"):
        TaskInvestigator().investigate(1)


def test_memory_forensics_with_gc_log() -> None:
    d = SYN / "heartbeat-gc"
    rep = MemoryForensics().analyze(event_log=d / "eventlog.jsonl", gc_log=d / "executor-3-gc.log")
    assert rep.data["gc_logs"] and rep.data["gc_logs"][0]["pauses"] > 0
    assert "memory" in rep.data and rep.findings()


def test_streaming_investigator_offline_and_errors() -> None:
    rep = StreamingInvestigator().investigate(progress=SYN / "streaming-lag" / "progress.jsonl")
    assert rep.data["queries"] and rep.data["queries"][0]["bottleneck"]
    con = _quiet()
    assert "Streaming bottlenecks" in rep.show_bottlenecks(console=con)
    assert rep.show_failure_hypotheses(console=con).strip()
    tl = rep.timeline().events
    assert tl and all(e.lane.startswith("streaming") for e in tl)
    with pytest.raises(EvidenceSourceError, match="no streaming query evidence"):
        StreamingInvestigator().investigate()


def test_spark_forensics_sources_without_a_session(tmp_path: Path) -> None:
    app = simple_app(failure_text=OOM_TRACE, ok=False)
    logdir = tmp_path / "events"
    logdir.mkdir()
    app_id = app.model().app.app_id
    assert app_id
    app.write(logdir / app_id)
    inc = SparkForensics(event_log_dir=logdir).investigate(app_id)
    assert inc.top_hypothesis is not None and inc.top_hypothesis.key == "executor-heap-oom"

    rest_app = (FIXTURES / "rest" / "4.0.5" / "APP_ID").read_text().strip()
    inc2 = SparkForensics(history_server="http://history:18080", rest_transport=rest_transport()).investigate(rest_app)
    assert any(lim.code == "rest-aggregates" for lim in inc2.limitations)
    with pytest.raises(EvidenceSourceError, match="no application id"):
        SparkForensics().investigate()
    with pytest.raises(EvidenceSourceError, match="no event log, History Server"):
        SparkForensics(event_log_dir=tmp_path / "missing").investigate("app-1")


def test_event_log_investigator_with_baseline_and_stack_trace(tmp_path: Path) -> None:
    base = simple_app().write(tmp_path / "base.json")
    cur = simple_app(failure_text=OOM_TRACE, ok=False).write(tmp_path / "cur.json")
    inc = EventLogInvestigator().investigate(cur, baseline=base, stack_traces=[OOM_TRACE])
    status = {c.source: c.status for c in inc.coverage}
    assert status["baseline"] == "collected" and status["stack-trace:user"] == "collected"
    assert severity_at_least(inc, Severity.HIGH)


# ---------------------------------------------------------------------- console reporting
def test_console_renderers_cover_every_view(tmp_path: Path) -> None:
    inc = EventLogInvestigator().investigate(simple_app(failure_text=OOM_TRACE, ok=False).write(tmp_path / "a.json"))
    con = _quiet()
    for text in (
        rc.print_summary(inc, console=con),
        rc.print_root_causes(inc, console=con),
        rc.print_timeline(inc, console=con, limit=3),
        rc.print_evidence(inc, console=con, limit=3),
        rc.print_recommendations(inc, console=con),
    ):
        assert text.strip()
    res = ExceptionAnalyzer().analyze(OOM_TRACE)
    assert "OutOfMemoryError" in rc.print_cause_chain(res, console=con)
    assert "Recommendations" in rc.print_exception_recommendations(res, console=con)
    unknown = ExceptionAnalyzer().analyze("com.acme.Opaque: code 7")
    assert "No known failure kind" in rc.print_exception_recommendations(unknown, console=con)
    cmp = ExecutionComparator().compare(
        REAL / "healthy-baseline.jsonl.gz", REAL / "healthy-drift.jsonl.gz", allow_different_workloads=True
    )
    assert "Significant changes" in rc.print_comparison(cmp, console=con) or "No significant" in rc.print_comparison(
        cmp, console=con
    )
    assert "field" in rc.print_report({"a": [1, 2]}, console=con, title="T")


def test_console_markup_in_exception_text_is_escaped() -> None:
    res = ExceptionAnalyzer().analyze("java.lang.IllegalStateException: [red]x[/red]\n\tat a.B.c(B.java:1)")
    assert "[red]x[/red]" in rc.print_cause_chain(res, console=_quiet())


# ---------------------------------------------------------------------- AI providers over a mock wire
class _Answer(BaseModel):
    summary: str
    confidence: float


def _request() -> object:
    from wisen_sparkforensics.providers.base import AIRequest

    return AIRequest(task="explain", system="sys", user="usr", schema=_Answer, max_output_tokens=512)


def test_anthropic_provider_request_shape_and_stop_reasons(monkeypatch: pytest.MonkeyPatch) -> None:
    anthropic = pytest.importorskip("anthropic")
    from wisen_sparkforensics.providers.anthropic_provider import DEFAULT_MODEL, AnthropicProvider

    seen: list[dict[str, object]] = []
    replies: list[dict[str, object]] = []

    def handler(req: Any) -> Any:
        http = type(req).__module__.split(".")[0]
        body = json.loads(req.content)
        seen.append({"body": body, "beta": req.headers.get("anthropic-beta", "")})
        return __import__(http).Response(200, json=replies.pop(0))

    def reply(stop: str, text: str) -> dict[str, object]:
        return {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": DEFAULT_MODEL,
            "content": [{"type": "text", "text": text}],
            "stop_reason": stop,
            "stop_sequence": None,
            "usage": {"input_tokens": 11, "output_tokens": 7},
        }

    monkeypatch.setenv("SF_TEST_ANTHROPIC_KEY", "test-key")
    p = AnthropicProvider(api_key_env="SF_TEST_ANTHROPIC_KEY")
    http = pytest.importorskip("httpx2") if anthropic.__version__.split(".")[0] >= "2" else httpx
    p.client = anthropic.Anthropic(api_key="test-key", http_client=http.Client(transport=http.MockTransport(handler)))
    replies.append(reply("end_turn", '{"summary": "heap exhausted", "confidence": 0.9}'))
    out = p.complete(_request())  # type: ignore[arg-type]
    assert out.data.summary == "heap exhausted" and out.input_tokens == 11 and out.model == DEFAULT_MODEL  # type: ignore[attr-defined]
    body = seen[0]["body"]
    assert isinstance(body, dict)
    assert body["model"] == "claude-opus-5-5" and body["fallbacks"] == "default"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert "server-side-fallback-2026-07-01" in str(seen[0]["beta"])
    replies.append(reply("refusal", ""))
    with pytest.raises(ProviderError, match="declined"):
        p.complete(_request())  # type: ignore[arg-type]
    replies.append(reply("max_tokens", '{"summary": "x'))
    with pytest.raises(ProviderError, match="max_output_tokens"):
        p.complete(_request())  # type: ignore[arg-type]
    monkeypatch.delenv("SF_TEST_ANTHROPIC_KEY")
    with pytest.raises(ProviderError, match="not set"):
        AnthropicProvider(api_key_env="SF_TEST_ANTHROPIC_KEY")


def test_openai_provider_needs_model_and_validates(monkeypatch: pytest.MonkeyPatch) -> None:
    openai = pytest.importorskip("openai")
    from wisen_sparkforensics.providers.openai_provider import OpenAIProvider

    with pytest.raises(ProviderError, match="set ai.model"):
        OpenAIProvider(model=None)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="not set"):
        OpenAIProvider(model="m")

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(
            200,
            json={
                "id": "c1",
                "object": "chat.completion",
                "created": 0,
                "model": body["model"],
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": '{"summary": "skew", "confidence": 0.5}'},
                    }
                ],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
            },
        )

    p = OpenAIProvider(model="local-model", base_url="http://127.0.0.1:9/v1")
    assert p.name == "openai-compatible"
    p.client = openai.OpenAI(
        api_key="x", base_url="http://127.0.0.1:9/v1", http_client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    out = p.complete(_request())  # type: ignore[arg-type]
    assert out.data.summary == "skew" and out.output_tokens == 2  # type: ignore[attr-defined]


# ---------------------------------------------------------------------- safe I/O
def test_a_failing_source_is_isolated_and_recorded(tmp_path: Path) -> None:
    from wisen_sparkforensics import ForensicInvestigation

    inv = ForensicInvestigation().add_model(simple_app().model())
    inv._guard("exploding-source", lambda: [][1])
    inc = inv.run()
    item = next(c for c in inc.coverage if c.source == "exploding-source")
    assert item.status == "failed" and "IndexError" in item.detail
    with pytest.raises(IndexError):
        ForensicInvestigation(strict=True)._guard("x", lambda: [][1])


def test_safe_io_limits_and_record_formats(tmp_path: Path) -> None:
    import gzip

    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 100)
    with pytest.raises(InputTooLargeError):
        read_bytes_limited(big, 10)
    with pytest.raises(EvidenceSourceError):
        read_bytes_limited(tmp_path / "missing.txt")
    with pytest.raises(InputTooLargeError):
        gunzip_limited(gzip.compress(b"y" * 5000), 100)
    gz = tmp_path / "t.log.gz"
    gz.write_bytes(gzip.compress(b"hello\n"))
    assert read_text_limited(gz) == "hello\n"
    with open_text_stream(gz) as fh:
        assert fh.read() == "hello\n"
    with pytest.raises(EvidenceSourceError):
        open_text_stream(tmp_path / "nope.log")
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(EvidenceSourceError, match="invalid JSON"):
        load_json_limited(bad)

    arr = tmp_path / "arr.json"
    arr.write_text('  [{"a": 1}, {"a": 2}]', encoding="utf-8")
    assert [r["a"] for r in iter_json_records(arr)] == [1, 2]
    lines = tmp_path / "l.jsonl"
    lines.write_text('{"a": 1}\nnot json\n\n{"a": 3}\n', encoding="utf-8")
    assert [r["a"] for r in iter_json_records(lines)] == [1, 3]
    pretty = tmp_path / "p.json"
    pretty.write_text('{\n  "a": 9\n}\n', encoding="utf-8")
    assert list(iter_json_records(pretty)) == [{"a": 9}]
    gzl = tmp_path / "g.jsonl.gz"
    gzl.write_bytes(gzip.compress(b'{"a": 1}\n{"a": 2}\n'))
    assert len(list(iter_json_records(gzl))) == 2
    gza = tmp_path / "ga.json.gz"
    gza.write_bytes(gzip.compress(b'[{"a": 1}]'))
    assert list(iter_json_records(gza)) == [{"a": 1}]
    empty = tmp_path / "e.json.gz"
    empty.write_bytes(gzip.compress(b"   "))
    assert list(iter_json_records(empty)) == []
    capped = tmp_path / "c.jsonl"
    capped.write_text('{"a": 1}\n' + '{"a": 2}\n' * 50, encoding="utf-8")
    with pytest.raises(InputTooLargeError):
        list(iter_json_records(capped, limit=50))


# ---------------------------------------------------------------------- utilities
def test_stats_helpers_edge_cases() -> None:
    assert stats.median([]) is None and stats.median([1, 3]) == 2
    assert stats.percentile([], 50) is None and stats.percentile([1, 2, 3], 100) == 3
    assert stats.mad([]) is None and stats.mad([1, 1, 4]) == 0
    assert stats.coefficient_of_variation([1]) is None and stats.coefficient_of_variation([0, 0]) is None
    assert stats.coefficient_of_variation([1, 3]) == pytest.approx(0.5)
    assert stats.gini([]) is None and stats.gini([0, 0]) == 0.0
    assert stats.gini([1, 1, 1]) == pytest.approx(0.0) and stats.gini([0, 0, 0, 10]) == pytest.approx(0.75)
    assert stats.zscores([5, 5]) == [0.0, 0.0] and stats.zscores([]) == []
    assert stats.zscores([1, 3]) == [-1.0, 1.0]
    assert stats.modified_zscores([]) == [] and stats.modified_zscores([2, 2, 2]) == [0.0] * 3
    mz = stats.modified_zscores([1, 1, 1, 1, 9])
    assert mz[-1] > 3.5 and mz[0] == 0.0
    assert stats.modified_zscores([1, 2, 3, 4, 100])[-1] > 3.5
    assert stats.iqr_bounds([1, 2, 3]) is None
    lo, hi = stats.iqr_bounds([1, 2, 3, 4]) or (0, 0)
    assert lo < 1 < 4 < hi
    assert stats.ewma([]) == [] and stats.ewma([10, 0], alpha=0.5) == [10, 5]
    assert stats.safe_ratio(1, 0) is None and stats.safe_ratio(None, 1) is None and stats.safe_ratio(1, 4) == 0.25
    assert stats.is_monotonic_increasing([1, 2, 3]) and not stats.is_monotonic_increasing([1, 2])
    assert not stats.is_monotonic_increasing([3, 3, 3]) and stats.is_monotonic_increasing([10, 9.9, 11], tolerance=0.02)
    assert stats.linear_slope([1]) is None and stats.linear_slope([0, 2, 4]) == pytest.approx(2.0)
    assert stats.linear_slope([1, float("nan")]) is None
    assert stats.pearson([1, 2], [1, 2]) is None and stats.pearson([1, 1, 1], [1, 2, 3]) is None
    assert stats.pearson([1, 2, 3], [2, 4, 6]) == pytest.approx(1.0)


def test_units_parse_and_format() -> None:
    assert units.parse_size("4g") == 4 * 1024**3 and units.parse_size("512m") == 512 * 1024**2
    assert units.parse_size("1.5KiB") == 1536 and units.parse_size(2, "k") == 2048
    assert units.parse_size(None) is None and units.parse_size("lots") is None
    assert units.parse_size("1024") == 1024
    assert units.parse_duration_ms("120s") == 120000 and units.parse_duration_ms("10min") == 600000
    assert units.parse_duration_ms("500") == 500 and units.parse_duration_ms(2, "s") == 2000
    assert units.parse_duration_ms(None) is None and units.parse_duration_ms("soon") is None
    assert units.parse_duration_ms("1000us") == 1.0
    assert units.fmt_bytes(None) == "n/a" and units.fmt_bytes(10) == "10 B" and units.fmt_bytes(2048) == "2.0 KiB"
    assert units.fmt_bytes(5 * 1024**5) == "5120.0 TiB"
    assert units.fmt_ms(None) == "n/a" and units.fmt_ms(5) == "5 ms" and units.fmt_ms(5000) == "5.0 s"
    assert units.fmt_ms(600_000) == "10.0 min" and units.fmt_ms(3.6e7) == "10.0 h"
    assert units.fmt_time(None) == "n/a" and units.fmt_time(0) == "1970-01-01 00:00:00.000Z"
    assert units.fmt_pct(None) == "n/a" and units.fmt_pct(0.25) == "25%"
    assert units.parse_iso_ms("1970-01-01T00:00:01Z") == 1000
    assert units.parse_iso_ms("1970-01-01T01:00:00+01:00") == 0
    assert units.parse_iso_ms("1970-01-01 00:00:00.5") == 500
    assert units.parse_iso_ms("1970-01-01T00:00:00", assume_utc=False) is None
    assert units.parse_iso_ms("") is None and units.parse_iso_ms("yesterday") is None


def test_logging_json_formatter_and_configuration(capsys: pytest.CaptureFixture[str]) -> None:
    logger = get_logger("test")
    assert logger.name == "wisen_sparkforensics.test" and get_logger().name == "wisen_sparkforensics"
    rec = logging.LogRecord("x", logging.ERROR, __file__, 1, "boom %s", ("now",), None)
    rec.fields = {"rule": "MEM001"}
    try:
        raise ValueError("inner")
    except ValueError:
        import sys

        rec.exc_info = sys.exc_info()
    out = json.loads(JsonFormatter().format(rec))
    assert out["message"] == "boom now" and out["rule"] == "MEM001" and "ValueError" in out["exception"]
    root = logging.getLogger("wisen_sparkforensics")
    saved = (root.level, list(root.handlers), root.propagate)
    try:
        configure_logging("info", json_output=True)
        log_event(get_logger("t2"), logging.INFO, "hello", stage=3)
        err = capsys.readouterr().err
        assert json.loads(err.strip().splitlines()[-1])["stage"] == 3
        configure_logging("warning")
        assert root.level == logging.WARNING
    finally:
        root.setLevel(saved[0])
        root.handlers[:] = saved[1]
        root.propagate = saved[2]


def test_optional_dependency_error_message() -> None:
    e = OptionalDependencyError("The dashboard", "dashboard", "fastapi")
    assert 'pip install "wisen-sparkforensics[dashboard]"' in str(e) and isinstance(e, ImportError)
    assert isinstance(e, SparkForensicsError)
    assert "pip install lz4" in str(OptionalDependencyError("lz4 event logs", None, "lz4"))


def test_healthy_run_is_labelled_no_failure() -> None:
    from wisen_sparkforensics import ForensicInvestigation

    inc = ForensicInvestigation().add_model(simple_app().model()).run()
    assert inc.status.value == "no-incident" and inc.classification.primary_label == "No failure observed"
    assert "No failure observed" in rc.print_summary(inc, console=_quiet())
