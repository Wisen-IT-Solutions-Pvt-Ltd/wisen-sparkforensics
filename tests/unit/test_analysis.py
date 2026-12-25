from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from builders import OOM_TRACE, EventLogBuilder, exception_failure, executor_lost, simple_app
from wisen_sparkforensics.analyzers import (
    DataContract,
    SchemaHistory,
    analyze_executors,
    capture_environment,
    classify_removal,
    compare_schemas,
    diff_environments,
    serialization_context,
)
from wisen_sparkforensics.analyzers.dataquality import files_in_error
from wisen_sparkforensics.anomalies import (
    DetectorConfig,
    change_points,
    detect,
    ewma_anomalies,
    iqr,
    modified_zscore,
    seasonal_baseline,
    zscore,
)
from wisen_sparkforensics.classification import IncidentClassifier
from wisen_sparkforensics.comparison import ExecutionComparator, summarize
from wisen_sparkforensics.correlation import CorrelationEngine
from wisen_sparkforensics.drift import classify_key, compare_configs, deprecated_in
from wisen_sparkforensics.investigation import ForensicInvestigation
from wisen_sparkforensics.models.common import (
    Category,
    FindingRole,
    HypothesisStatus,
    Reliability,
    Severity,
    SourceType,
)
from wisen_sparkforensics.models.findings import Finding
from wisen_sparkforensics.rootcause import RootCauseEngine
from wisen_sparkforensics.timeline import build_timeline, compare_timelines, critical_path, export_timeline, job_gaps

STORE = None


def _store() -> object:
    from wisen_sparkforensics.evidence.store import EvidenceStore

    return EvidenceStore("INV-t")


def f(
    rule: str,
    hyp: str,
    conf: float,
    *,
    role: FindingRole = FindingRole.CAUSE,
    t: int | None = 1000,
    confirming: bool = False,
    contradicts: list[str] | None = None,
    subject: str = "x",
    store: object = None,
) -> Finding:
    ev = []
    if store is not None:
        ev = [store.record(SourceType.EVENT_LOG, "log", "x", f"{rule} evidence", key=f"{rule}{hyp}", time_ms=t)]  # type: ignore[attr-defined]
    return Finding(
        evidence_ids=ev,
        id=f"FND-{rule}-{hyp}",
        rule_id=rule,
        title=rule,
        category=Category.MEMORY,
        severity=Severity.HIGH,
        confidence=conf,
        role=role,
        hypothesis=hyp,
        summary=f"{rule} {hyp}",
        subject=subject,
        time_ms=t,
        confirming=confirming,
        attributes={"contradicts": contradicts} if contradicts else {},
    )


# ---------------------------------------------------------------------- root cause
def test_root_cause_causal_ordering_and_symptoms() -> None:
    st = _store()
    hyps = RootCauseEngine().analyze(
        [
            f("MEM004", "container-memory-limit", 0.92, t=1000, confirming=True, store=st),
            f("EXEC001", "executor-loss", 0.9, role=FindingRole.SYMPTOM, t=1200, store=st),
            f("SHF001", "fetch-failure-after-loss", 0.9, role=FindingRole.SYMPTOM, t=1500, store=st),
        ],
        st,
    )  # type: ignore[arg-type]
    by = {h.key: h for h in hyps}
    root = by["container-memory-limit"]
    assert root.status is HypothesisStatus.CONFIRMED and root.initiating and root.rank == 1
    assert by["executor-loss"].status is HypothesisStatus.SYMPTOM and root.id in by["executor-loss"].explained_by
    assert "RC-fetch-failure-after-loss" in by["executor-loss"].explains


def test_root_cause_timing_contradiction_blocks_link() -> None:
    hyps = RootCauseEngine().analyze(
        [
            f("GC002", "gc-pressure", 0.7, t=900_000),
            f("EXEC002", "executor-heartbeat-timeout", 0.85, t=1000),
        ]
    )
    hb = next(h for h in hyps if h.key == "executor-heartbeat-timeout")
    assert not hb.explained_by and any("link not applied" in x for x in hb.confidence_explanation)


def test_contradiction_lowers_confidence_and_blocks_confirmation() -> None:
    hyps = RootCauseEngine().analyze(
        [
            f("EXEC003", "executor-killed-sigkill", 0.95, confirming=True),
            f("EXEC007", "x", 0.85, role=FindingRole.CONTRADICTS, contradicts=["executor-killed-sigkill"]),
        ]
    )
    h = hyps[0]
    assert h.confidence < 0.95 * 0.6 and h.status is not HypothesisStatus.CONFIRMED and h.contradictory_findings


def test_independent_support_combines_and_downstream_cause_demoted() -> None:
    st = _store()
    hyps = RootCauseEngine().analyze(
        [
            f("A", "gc-pressure", 0.6, t=1000, store=st),
            f("B", "gc-pressure", 0.6, t=1100, store=st),
            f("C", "executor-heartbeat-timeout", 0.6, t=2000, store=st),
        ],
        st,
    )  # type: ignore[arg-type]
    gc = next(h for h in hyps if h.key == "gc-pressure")
    assert abs(gc.confidence - 0.84) < 1e-6
    hb = next(h for h in hyps if h.key == "executor-heartbeat-timeout")
    assert hb.status is HypothesisStatus.CONTRIBUTING


def test_weak_evidence_is_insufficient_and_unsupported_findings_weigh_less() -> None:
    hyps = RootCauseEngine().analyze([f("X", "data-skew", 0.2)])
    assert hyps[0].status is HypothesisStatus.INSUFFICIENT
    no_ev = RootCauseEngine().analyze([f("Y", "data-skew", 0.8)])[0]
    st = _store()
    with_ev = RootCauseEngine().analyze([f("Y", "data-skew", 0.8, store=st)], st)[0]  # type: ignore[arg-type]
    assert no_ev.confidence < with_ev.confidence


# ---------------------------------------------------------------------- end-to-end
def test_inconclusive_when_nothing_explains_failure() -> None:
    b = simple_app(failure_text="com.acme.Opaque: code 7", ok=False, attempts=1)
    inc = ForensicInvestigation().add_model(b.model()).run()
    assert inc.status.value == "inconclusive" and inc.top_hypothesis is None


def test_classification_custom_category_and_impact() -> None:
    b = simple_app(failure_text=OOM_TRACE, ok=False)
    inv = ForensicInvestigation()
    inv.config.custom_categories = {
        "acme-memory": {"label": "ACME memory sizing", "parent": "memory", "hypotheses": ["executor-heap-oom"]}
    }
    inc = inv.add_model(b.model()).run()
    assert inc.classification.primary_label == "ACME memory sizing" and inc.classification.path == [
        "memory",
        "acme-memory",
    ]
    assert inc.classification.severity is Severity.CRITICAL and inc.classification.impact["failed_jobs"] == 1
    cl = IncidentClassifier().classify(b.model(), [], [])
    assert cl.primary == "unknown"


# ---------------------------------------------------------------------- executors
@pytest.mark.parametrize(
    "reason,kind,expected",
    [
        ("Container killed by YARN for exceeding physical memory limits", "container-memory-kill", False),
        ("Executor heartbeat timed out after 125000 ms", "heartbeat-timeout", False),
        ("Executor decommission: x", "decommissioned", True),
        ("Exit status: 137", "sigkill", False),
        ("Command exited with code 52", "spark-oom-exit", False),
        ("exited with exit code 143", "sigterm", None),
        ("", "unknown", None),
    ],
)
def test_removal_classification(reason: str, kind: str, expected: bool | None) -> None:
    rc = classify_removal(reason)
    assert rc.kind == kind and rc.expected is expected


def test_killed_by_driver_expected_only_with_dynamic_allocation() -> None:
    assert classify_removal("Executor killed by driver.", dynamic_allocation=True).expected is True
    assert classify_removal("Executor killed by driver.").expected is None


def test_platform_event_upgrades_sigkill() -> None:
    from wisen_sparkforensics.sources.platform import PlatformEvent

    b = EventLogBuilder().executor("1", host="n1")
    b.job(0, [0], at=1000).stage(0, at=2000)
    b.task(0, 0, end=executor_lost("1", "Exit status: 137"))
    b.remove_executor("1", "Exit status: 137", at=4000).end(5000)
    m = b.model()
    ev = PlatformEvent("kubernetes", "oom-killed", "OOMKilled", "x", m.executors[-1].removed_ms, executor_id="1")
    v = analyze_executors(m, [ev]).view("1")
    assert (
        v is not None
        and v.removal is not None
        and v.removal.kind == "container-memory-kill"
        and v.removal.basis == "platform-event"
    )


# ---------------------------------------------------------------------- timeline & correlation
def _app_with_gap() -> EventLogBuilder:
    b = EventLogBuilder().executor("1")
    b.job(0, [0], at=1000).stage(0, at=1100).task(0, 0, launch=1200).stage_end(0, at=3000, sub=1100).job_end(0, at=3100)
    b.job(1, [1], at=600000).stage(1, at=600100, parents=[0]).task(1, 1, launch=600200).stage_end(
        1, at=603000, parents=[0], sub=600100
    )
    b.job_end(1, at=603100)
    return b.end(604000)


def test_timeline_gaps_critical_path_and_exports(tmp_path: Path) -> None:
    m = _app_with_gap().model()
    gaps = job_gaps(m, 300_000)
    assert len(gaps) == 1 and gaps[0].duration_ms > 590_000
    assert [s.node for s in critical_path(m)] == ["stage 0", "stage 1"]
    tl = build_timeline(m)
    assert tl.events[0].kind == "application-start"
    for ext in ("json", "csv", "html"):
        assert export_timeline(tl, tmp_path / f"t.{ext}").stat().st_size > 100
    assert compare_timelines(tl, tl.filter(kinds={"job"}))["kind_differences"]


def test_correlation_identifier_and_temporal_limits() -> None:
    from wisen_sparkforensics.models.evidence import Evidence

    a = Evidence(
        id="a",
        source_type=SourceType.EVENT_LOG,
        category="executor-removed",
        summary="x",
        event_time_ms=1000,
        components={"executor": "3"},
    )
    b = Evidence(
        id="b",
        source_type=SourceType.KUBERNETES,
        category="platform-oom-killed",
        summary="y",
        event_time_ms=1500,
        components={"executor": "3"},
        clock="platform",
        reliability=Reliability.HIGH,
    )
    c = Evidence(
        id="c",
        source_type=SourceType.GC_LOG,
        category="gc-event",
        summary="z",
        event_time_ms=2000,
        clock="host:x",
        reliability=Reliability.HIGH,
    )
    res = CorrelationEngine(window_ms=5000).correlate([a, b, c])
    kinds = {r.kind for r in res.relationships}
    assert "identifier" in kinds
    temporal = [r for r in res.relationships if r.kind == "temporal"]
    assert all("not causation" in " ".join(r.limitations) for r in temporal)


# ---------------------------------------------------------------------- comparison, drift, anomalies
def test_comparison_significant_changes_and_fingerprint_guard() -> None:
    base = simple_app(conf={"spark.sql.shuffle.partitions": "200"})
    cand = simple_app(conf={"spark.sql.shuffle.partitions": "2000"}, failure_text=OOM_TRACE, ok=False)
    res = ExecutionComparator().compare(base.model(), cand.model())
    assert res.workload_match
    names = {c.name for c in res.significant}
    assert "status" in names and "spark.sql.shuffle.partitions" in names
    other = EventLogBuilder(name="other-app").executor("1")
    other.job(0, [0], at=1000).stage(0, name="save at other.py:3", at=1100).task(0, 0).stage_end(
        0, name="save at other.py:3", at=3000
    ).end()
    res2 = ExecutionComparator().compare(base.model(), other.model())
    assert not res2.workload_match and res2.warnings
    assert summarize(base.model()).kind == "wisen-sparkforensics/run-summary"


def test_drift_volatile_and_deprecated() -> None:
    d = compare_configs(
        {"spark.app.id": "a", "spark.executor.memory": "4g", "spark.ui.port": "4040"},
        {"spark.app.id": "b", "spark.executor.memory": "8g", "spark.extra": "1"},
    )
    assert [c.key for c in d.changed if c.before] == ["spark.executor.memory"] and "spark.ui.port" in d.removed
    assert classify_key("spark.memory.fraction") == ("memory", "high")
    assert (
        deprecated_in({"spark.blacklist.enabled": "true"}, "3.5.1")[0]["replacement"]
        == "spark.excludeOnFailure.enabled"
    )
    assert not deprecated_in({"spark.blacklist.enabled": "true"}, "3.0.0")


def test_anomaly_detectors() -> None:
    base = [100, 102, 98, 101, 99, 100, 103]
    assert zscore("d", base, 200) is not None and zscore("d", base, 101) is None
    assert modified_zscore("d", base, 200) is not None
    assert iqr("d", base, 200) is not None
    assert detect("d", base[:3], 500, cfg=DetectorConfig(min_samples=5)) is None  # too few samples
    const = modified_zscore("rate", [0, 0, 0, 0, 0], 0.5, DetectorConfig(min_relative_change=0.0))
    assert const is not None and math.isinf(const.score)
    assert detect("d", base, 104) is None  # within 20% relative-change suppression
    series = [10.0] * 20 + [50.0] + [10.0] * 5
    assert any(a.index == 20 for a in ewma_anomalies("s", series))
    cps = change_points([1.0] * 15 + [9.0] * 15)
    assert cps and 13 <= cps[0].index <= 17
    assert seasonal_baseline([1, 2], [0, 3600_000 * 24 * 7], 0) == [1, 2]


# ---------------------------------------------------------------------- data quality, serialization, dependencies
def test_schema_compare_history_and_contract_yaml(tmp_path: Path) -> None:
    a = {
        "type": "struct",
        "fields": [
            {"name": "id", "type": "long", "nullable": False},
            {"name": "amount", "type": "int", "nullable": True},
        ],
    }
    b = {
        "type": "struct",
        "fields": [
            {"name": "id", "type": "long", "nullable": False},
            {"name": "amount", "type": "string", "nullable": True},
            {"name": "new", "type": "int", "nullable": True},
        ],
    }
    d = compare_schemas(a, b)
    assert d.type_changed == {"amount": ("int", "string")} and "new" in d.added and not d.compatible
    h = SchemaHistory(tmp_path / "h.json")
    h.record("orders", a)
    h.record("orders", b)
    assert h.changes("orders")[0]["diff"]["type_changed"]
    (tmp_path / "c.yaml").write_text(
        "dataset: orders\ncolumns:\n  - name: id\n    nullable: false\n  - name: amount\n    min: 0\n"
    )
    c = DataContract.from_yaml(tmp_path / "c.yaml")
    assert c.columns[1].min == 0
    assert files_in_error("Encountered error while reading file s3a://lake/x/part-1.parquet.") == [
        "s3a://lake/x/part-1.parquet"
    ]


def test_serialization_context() -> None:
    sc = serialization_context(
        "Task not serializable\nSerialization stack:\n\t- object not serializable (class: com.acme.DbClient, value: x)\n"
        "\t- field (class: com.acme.Job, name: client, type: class com.acme.DbClient)"
    )
    assert sc.problem_class == "com.acme.DbClient" and sc.field_path and "connection" in sc.suggestion_keys
    assert "spark-object" in serialization_context("CONTEXT_ONLY_VALID_ON_DRIVER SparkContext").suggestion_keys


def test_environment_capture_and_diff() -> None:
    snap = capture_environment()
    assert snap["python"] and "pydantic" in snap["packages"]
    d = diff_environments(
        {"python": "3.11", "packages": {"a": "1"}}, {"python": "3.12", "packages": {"a": "2", "b": "1"}}
    )
    assert d.python_changed == ("3.11", "3.12") and d.changed == {"a": ("1", "2")} and d.added == {"b": "1"}


def test_task_failure_detail_in_incident_json_roundtrip() -> None:
    b = simple_app(failure_text=OOM_TRACE, ok=False)
    inc = ForensicInvestigation().add_model(b.model()).run()
    again = type(inc).from_json(inc.to_json())
    assert again.id == inc.id and again.top_hypothesis is not None and again.top_hypothesis.key == "executor-heap-oom"
    assert json.loads(inc.to_json(include_execution=False)).get("execution") is None
    assert exception_failure("a.B: c")["Class Name"] == "a.B"
