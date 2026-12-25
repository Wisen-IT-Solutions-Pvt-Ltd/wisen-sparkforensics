"""Data-skew rules (SKEW001-SKEW009)."""

from __future__ import annotations

from collections.abc import Iterator

from ...analyzers.skew import SkewStats
from ...models.common import Category, FindingRole, Severity, SourceType
from ...models.findings import Finding
from ...utils.units import fmt_ms
from ..base import Rule, rule
from ..context import RuleContext

K = Category.DATA_SKEW
DOC_AQE = "https://spark.apache.org/docs/latest/sql-performance-tuning.html#optimizing-skew-join"


def _stats_evidence(ctx: RuleContext, s: SkewStats) -> list[str | None]:
    return [
        ctx.derive(
            f"Stage {s.stage.key}: max/median task time {s.max_to_median:.1f}, slow-task data ratio "
            f"{(s.slow_data_ratio or 0):.1f}, Gini {(s.gini or 0):.2f}.",
            key=f"skew:{s.stage.key}",
            derived_from=[ctx.ev("app")],
            time_ms=s.stage.submission_ms,
            components={"stage": s.stage.key},
            attributes=s.to_dict(),
        )
    ]


def _verdict_rule(
    rid: str,
    name: str,
    verdict: str,
    hyp: str,
    desc: str,
    remediation: str,
    *,
    category: Category = K,
    role: FindingRole = FindingRole.CAUSE,
    contradicts: tuple[str, ...] = (),
    conf: float = 0.75,
) -> Rule:
    @rule(
        rid,
        name,
        category=category,
        severity=Severity.MEDIUM,
        confidence=conf,
        description=desc,
        requires={"tasks"},
        hypothesis=hyp,
        role=role,
        contradicts=contradicts,
        remediation=remediation,
        verification="The stage's max/median task time falls below 3 in the rerun.",
        doc_refs=(DOC_AQE,),
        groups=("skew",),
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        hits = [s for s in ctx.skew.stages if s.verdict == verdict]
        if hits:
            s = max(hits, key=lambda x: x.max_to_median or 0)
            yield ctx.finding(
                f"stage {s.stage.key}",
                f"Stage {s.stage.key}: slowest task {fmt_ms(s.duration_max)} vs median "
                f"{fmt_ms(s.duration_median)} ({s.max_to_median:.1f}x). {s.explanation}.",
                evidence=_stats_evidence(ctx, s),
                components={"stage": s.stage.key},
                attributes={"stages": [h.stage.key for h in hits[:20]], **s.to_dict()},
            )

    return check


SKEW001 = _verdict_rule(
    "SKEW001",
    "Data skew in a shuffle stage",
    "data-skew",
    "data-skew",
    "The slowest tasks of a shuffle stage read several times more shuffle data than the median task; the delay follows the data.",
    "Enable AQE skew join (spark.sql.adaptive.skewJoin.enabled), salt hot keys, or pre-aggregate before the join.",
)
SKEW002 = _verdict_rule(
    "SKEW002",
    "Uneven input partitions",
    "uneven-input",
    "uneven-input-partitioning",
    "The slowest tasks of a scan stage read far more input than the median: input files or splits are uneven.",
    "Compact small files and split very large unsplittable files (gzip CSV/JSON); check spark.sql.files.maxPartitionBytes.",
)
SKEW003 = _verdict_rule(
    "SKEW003",
    "Slow executor, not skewed data",
    "slow-executor",
    "slow-executor",
    "The slow tasks read ordinary amounts of data but ran mostly on one executor: the machine, not the data, was slow.",
    "Inspect that host (CPU steal, throttling, disk); enable speculation for this workload if hosts vary.",
    category=Category.INFRASTRUCTURE,
    contradicts=("data-skew", "uneven-input-partitioning"),
)
SKEW007 = _verdict_rule(
    "SKEW007",
    "Tasks waited on something external",
    "external-latency",
    "external-latency",
    "Slow tasks read ordinary data on several executors and used little CPU: they waited on I/O, an external service or locks.",
    "Look at what the stage calls (JDBC, REST, UDFs with network calls, object-store listing) and its latency.",
    category=Category.PERFORMANCE,
    contradicts=("data-skew",),
    conf=0.6,
)
SKEW008 = _verdict_rule(
    "SKEW008",
    "Stragglers bound by GC",
    "gc-pressure",
    "gc-pressure",
    "Slow tasks spent a large share of their time in GC with ordinary data sizes.",
    "Reduce per-task heap pressure (see MEM001, GC001).",
    category=Category.MEMORY,
    role=FindingRole.CONTRIBUTING,
    contradicts=("data-skew",),
    conf=0.6,
)


@rule(
    "SKEW004",
    "Skewed join with AQE skew handling off",
    category=Category.CONFIGURATION,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="A skewed stage belongs to a SQL execution with a sort-merge join while AQE or its skew-join handling is disabled.",
    requires={"tasks", "sql", "environment"},
    hypothesis="data-skew",
    role=FindingRole.CONTRIBUTING,
    remediation="Set spark.sql.adaptive.enabled=true and spark.sql.adaptive.skewJoin.enabled=true (defaults since Spark 3.2).",
    doc_refs=(DOC_AQE,),
    groups=("skew", "sql"),
)
def aqe_off(ctx: RuleContext) -> Iterator[Finding]:
    if ctx.skew.aqe_enabled is not False and ctx.skew.aqe_skew_join is not False:
        return
    for s in ctx.skew.skewed():
        q = ctx.sql.view(s.stage.sql_execution_id) if s.stage.sql_execution_id is not None else None
        if q and any(j.startswith("SortMergeJoin") for j in q.joins_final):
            yield ctx.finding(
                f"stage {s.stage.key}",
                f"Skewed stage {s.stage.key} feeds a SortMergeJoin with AQE skew handling disabled.",
                evidence=[*_stats_evidence(ctx, s), ctx.ev("env")],
                components={"stage": s.stage.key},
            )
            return


@rule(
    "SKEW005",
    "Skewed aggregation",
    category=K,
    severity=Severity.MEDIUM,
    confidence=0.65,
    description="A skewed stage belongs to a SQL execution that aggregates without joining: some grouping keys hold most rows.",
    requires={"tasks", "sql"},
    hypothesis="data-skew",
    remediation="Two-phase aggregation with a salt column, or filter/handle the dominant keys separately.",
    groups=("skew", "sql"),
)
def agg_skew(ctx: RuleContext) -> Iterator[Finding]:
    for s in ctx.skew.skewed():
        q = ctx.sql.view(s.stage.sql_execution_id) if s.stage.sql_execution_id is not None else None
        if q and not q.joins_final and any("Aggregate" in n for n in q.execution.operator_names):
            yield ctx.finding(
                f"stage {s.stage.key}",
                f"Skewed stage {s.stage.key} is part of an aggregation (SQL {q.execution.execution_id}).",
                evidence=_stats_evidence(ctx, s),
                components={"stage": s.stage.key},
            )
            return


@rule(
    "SKEW006",
    "Hot or null keys in a profiled column",
    category=K,
    severity=Severity.HIGH,
    confidence=0.8,
    description="An explicitly authorized key profile shows a single key (or NULL) holding a large share of rows.",
    requires={"profile"},
    hypothesis="data-skew",
    params={"min_share": 0.2},
    remediation="Handle the hot key separately (broadcast its rows, salt it) or filter NULL keys before the join.",
    verification="Re-profile after the change; no key above the threshold.",
    groups=("skew", "dataquality"),
)
def hot_keys(ctx: RuleContext) -> Iterator[Finding]:
    for prof in ctx.inputs.profiles:
        total = float(prof.get("total") or 0)
        if not total:
            continue
        nulls = float(prof.get("null_count") or 0)
        top = prof.get("top_keys") or []
        share_top = float(top[0][1]) / total if top else 0.0
        if max(share_top, nulls / total) >= float(ctx.param("min_share")):
            what = "NULL" if nulls / total >= share_top else "one key"
            eid = ctx.store.record(
                SourceType.DATA_PROFILE,
                str(prof.get("dataset", "profile")),
                "key-profile",
                f"Column {prof.get('column')}: {what} holds {max(share_top, nulls / total):.0%} of {int(total)} sampled rows.",
                key=f"{prof.get('dataset')}:{prof.get('column')}",
                attributes={k: v for k, v in prof.items() if k != "top_keys"},
            )
            yield ctx.finding(
                f"column {prof.get('column')}",
                f"In {prof.get('dataset')}.{prof.get('column')}, {what} holds "
                f"{max(share_top, nulls / total):.0%} of sampled rows.",
                evidence=[eid],
                confirming=True,
            )
            return


@rule(
    "SKEW009",
    "AQE split skewed partitions",
    category=K,
    severity=Severity.INFO,
    confidence=0.85,
    description="The final adaptive plan contains skew-split shuffle reads: Spark detected and mitigated skew at runtime.",
    requires={"sql"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("skew", "sql"),
)
def aqe_skew_applied(ctx: RuleContext) -> Iterator[Finding]:
    hits = [q for q in ctx.model.sql if any("skew" in o.desc.lower() for o in q.final_operators)]
    if hits:
        yield ctx.finding(
            "sql",
            f"AQE handled skew in {len(hits)} SQL execution(s) (e.g. {hits[0].execution_id}).",
            evidence=[ctx.ev("app")],
        )
