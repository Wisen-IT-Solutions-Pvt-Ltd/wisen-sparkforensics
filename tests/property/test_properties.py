from __future__ import annotations

import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from wisen_sparkforensics.eventlogs.parser import ForensicEventLogParser
from wisen_sparkforensics.exception_intelligence import (
    ExceptionAnalyzer,
    fingerprint,
    normalize_message,
    parse_stack_trace,
)
from wisen_sparkforensics.models.execution import Distribution
from wisen_sparkforensics.rootcause import RootCauseEngine
from wisen_sparkforensics.security import Redactor
from wisen_sparkforensics.signatures import jaccard
from wisen_sparkforensics.sources import GCLogParser, LogParser
from wisen_sparkforensics.utils.stats import gini

FAST = settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@FAST
@given(st.text(max_size=3000))
def test_stack_trace_parser_never_crashes(text: str) -> None:
    e = parse_stack_trace(text)
    if e is not None:
        assert e.chain() and len(e.chain()) <= 50


@FAST
@given(
    st.lists(
        st.one_of(
            st.binary(max_size=200),
            st.dictionaries(
                st.text(max_size=20),
                st.one_of(st.integers(), st.text(max_size=20), st.none(), st.lists(st.integers())),
                max_size=6,
            ).map(lambda d: json.dumps(d).encode()),
        ),
        max_size=40,
    )
)
def test_event_parser_tolerates_arbitrary_lines(lines: list[bytes]) -> None:
    m = ForensicEventLogParser().parse(lines)
    assert m.diagnostics.events_parsed + m.diagnostics.malformed_lines <= len(lines) * 2


@FAST
@given(
    st.sampled_from(
        ["SparkListenerTaskEnd", "SparkListenerStageCompleted", "SparkListenerExecutorRemoved", "SparkListenerJobEnd"]
    ),
    st.dictionaries(
        st.sampled_from(
            ["Stage ID", "Task Info", "Task End Reason", "Stage Info", "Executor ID", "Job Result", "Timestamp"]
        ),
        st.one_of(
            st.integers(-5, 5),
            st.text(max_size=5),
            st.none(),
            st.dictionaries(st.text(max_size=8), st.integers(), max_size=3),
        ),
    ),
)
def test_event_parser_tolerates_wrong_field_types(kind: str, fields: dict[str, object]) -> None:
    ForensicEventLogParser().parse([json.dumps({"Event": kind, **fields}).encode()])


@FAST
@given(st.text(max_size=500))
def test_redaction_idempotent(text: str) -> None:
    r = Redactor(redact_hosts=True, redact_paths=True)
    once = r.redact_text(text)
    assert r.redact_text(once) == once


@FAST
@given(st.integers(0, 10**9), st.integers(0, 10**9))
def test_fingerprint_ignores_numbers(a: int, b: int) -> None:
    t = "java.io.IOException: failed to read block {} of file part-{}.parquet"
    pa, pb = parse_stack_trace(t.format(a, a + 1)), parse_stack_trace(t.format(b, b + 7))
    assert pa is not None and pb is not None and fingerprint(pa) == fingerprint(pb)
    assert normalize_message(t.format(a, b)) == normalize_message(t.format(b, a))


@FAST
@given(st.lists(st.floats(0, 1e9, allow_nan=False), min_size=1, max_size=200))
def test_distribution_invariants(values: list[float]) -> None:
    d = Distribution.from_values(values)
    assert d.minimum <= d.p50 <= d.p75 <= d.p90 <= d.p95 <= d.p99 <= d.maximum  # type: ignore[operator]
    g = gini(values)
    assert g is not None and -1e-9 <= g <= 1


@FAST
@given(st.sets(st.text(max_size=5), max_size=10), st.sets(st.text(max_size=5), max_size=10))
def test_jaccard_bounds(a: set[str], b: set[str]) -> None:
    j = jaccard(a, b)
    assert 0 <= j <= 1 and j == jaccard(b, a)


@FAST
@given(st.text(max_size=2000))
def test_log_and_gc_parsers_never_crash(text: str) -> None:
    LogParser().parse_text(text, name="x")
    GCLogParser().parse_text(text)


@FAST
@given(st.text(max_size=300))
def test_analyzer_never_crashes(text: str) -> None:
    ExceptionAnalyzer().analyze(text=text)


def test_root_cause_engine_deterministic() -> None:
    from builders import OOM_TRACE, make_context, make_inputs, simple_app
    from wisen_sparkforensics.rules.engine import RuleEngine
    from wisen_sparkforensics.rules.registry import default_registry

    runs = []
    for _ in range(3):
        c = make_context(make_inputs(simple_app(failure_text=OOM_TRACE, ok=False)))
        findings, _ = RuleEngine(default_registry()).run(c)
        hyps = RootCauseEngine().analyze(findings, c.store)
        runs.append([(h.key, h.status, h.confidence, h.rank) for h in hyps])
    assert runs[0] == runs[1] == runs[2]
