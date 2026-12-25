"""Structured Streaming rules (STR001-STR016). Checkpoints are never read, modified or deleted."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from ...analyzers.streaming import StreamingQueryAnalysis
from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import fmt_ms, fmt_pct
from ..base import Rule, rule
from ..context import RuleContext
from ..helpers import exception_rule

T = Category.STREAMING
DOC = "https://spark.apache.org/docs/latest/structured-streaming-programming-guide.html#monitoring-streaming-queries"


def _progress_ev(ctx: RuleContext, a: StreamingQueryAnalysis, what: str) -> list[str | None]:
    return [
        ctx.derive(
            f"Query {a.query.name or a.query.query_id}: {what}",
            key=f"{a.query.query_id}:{what[:40]}",
            derived_from=[ctx.ev(f"stream:{a.query.query_id}") or ctx.ev("app")],
            time_ms=a.query.progress[-1].timestamp_ms if a.query.progress else None,
            components={"query": a.query.query_id},
            attributes=a.to_dict(),
        )
    ]


def _qrule(
    rid: str,
    name: str,
    hyp: str,
    desc: str,
    remediation: str,
    test: Callable[[RuleContext, StreamingQueryAnalysis], str | None],
    *,
    conf: float = 0.75,
    sev: Severity = Severity.MEDIUM,
    role: FindingRole = FindingRole.CAUSE,
    params: dict[str, Any] | None = None,
    verification: str = "Watch the next batches' progress for the metric to recover.",
) -> Rule:
    @rule(
        rid,
        name,
        category=T,
        severity=sev,
        confidence=conf,
        description=desc,
        requires={"streaming"},
        hypothesis=hyp,
        role=role,
        params=params or {},
        remediation=remediation,
        verification=verification,
        doc_refs=(DOC,),
        groups=("streaming",),
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        for a in ctx.streaming:
            msg = test(ctx, a)
            if msg:
                yield ctx.finding(
                    f"query {a.query.name or a.query.query_id}",
                    msg,
                    evidence=_progress_ev(ctx, a, msg),
                    components={"query": a.query.query_id},
                )

    return check


@rule(
    "STR001",
    "Streaming query terminated with an exception",
    category=T,
    severity=Severity.CRITICAL,
    confidence=0.95,
    description="A streaming query stopped because of an exception. The exception's own findings give the cause.",
    requires={"streaming"},
    hypothesis="streaming-query-failure",
    role=FindingRole.SYMPTOM,
    remediation="Fix the cause in the exception; restart the query on the same checkpoint once fixed.",
    verification="The query runs past the failing batch.",
    doc_refs=(DOC,),
    groups=("streaming",),
)
def terminated(ctx: RuleContext) -> Iterator[Finding]:
    qs = [q for q in ctx.model.streaming if q.exception]
    if qs:
        yield ctx.finding(
            f"query {qs[0].name or qs[0].query_id}",
            f"{len(qs)} streaming query(ies) terminated; "
            f"{qs[0].name or qs[0].query_id}: {(qs[0].exception or '').splitlines()[0][:200]}",
            evidence=[ctx.ev(f"stream:{q.query_id}") for q in qs],
            confirming=True,
            components={"query": qs[0].query_id},
        )


STR002 = _qrule(
    "STR002",
    "Query falls behind its input",
    "streaming-lag",
    "In most batches with input, rows arrived faster than they were processed.",
    "Add executors/cores, increase shuffle parallelism for stateful stages, or cap intake (maxOffsetsPerTrigger) while catching up.",
    lambda ctx, a: (
        (
            f"Input exceeded processing rate in {a.behind_batches} of {a.batches} batches "
            f"(mean in {a.mean_input_rps or 0:.0f} rows/s vs processed {a.mean_processed_rps or 0:.0f} rows/s)."
        )
        if a.behind_fraction is not None
        and a.behind_fraction >= float(ctx.param("min_fraction"))
        and a.batches >= int(ctx.param("min_batches"))
        else None
    ),
    params={"min_fraction": 0.5, "min_batches": 5},
    conf=0.7,
)
STR003 = _qrule(
    "STR003",
    "Micro-batches stalled",
    "streaming-stall",
    "The gap between consecutive progress reports was many times the usual interval.",
    "Check whether a batch hung (look at the active stage), the source blocked, or the driver was paused (GC).",
    lambda ctx, a: (
        f"Longest gap between batches {fmt_ms(a.max_gap_ms)} vs median interval {fmt_ms(a.interval_median_ms)}."
        if a.stalled
        else None
    ),
    sev=Severity.HIGH,
    conf=0.7,
)


def _state_growth(ctx: RuleContext, a: StreamingQueryAnalysis) -> str | None:
    rows = a.state_rows
    if len(rows) < int(ctx.param("min_batches")) or not a.state_growth_monotonic or rows[-1] < 2 * max(rows[0], 1):
        return None
    has_wm = any(p.watermark for p in a.query.progress)
    return f"State rows grew in every batch, from {rows[0]:.0f} to {rows[-1]:.0f} over {len(rows)} batches" + (
        " although a watermark is set (check that the stateful operator uses the watermarked column)."
        if has_wm
        else ", and no watermark is defined."
    )


STR004 = _qrule(
    "STR004",
    "State grows without bound",
    "state-growth",
    "State store rows grew in every batch over a long window; with no watermark, or one the operator does not use, state never shrinks. "
    "Short runs of a new aggregation also grow, so the rule needs many batches.",
    "Define a watermark on the event-time column used by the stateful operator, or use state TTL (transformWithState).",
    _state_growth,
    params={"min_batches": 10},
    conf=0.6,
)
STR005 = _qrule(
    "STR005",
    "Watermark stopped advancing",
    "watermark-stagnation",
    "The watermark stayed the same across many batches that had input.",
    "Check event-time values in the input (late or bad timestamps hold the watermark back) and idle partitions/sources.",
    lambda ctx, a: (
        f"Watermark unchanged for {a.watermark_stuck_batches} consecutive batches with input."
        if a.watermark_stuck_batches >= int(ctx.param("min_batches"))
        else None
    ),
    params={"min_batches": 5},
    conf=0.7,
)
STR011 = _qrule(
    "STR011",
    "Query restarted repeatedly",
    "query-restarts",
    "The same query id ran with several run ids: it was restarted.",
    "Look at why it stopped each time (exceptions in earlier runs, deployments).",
    lambda ctx, a: f"Query restarted {a.restarts} time(s)." if a.restarts >= int(ctx.param("min_restarts")) else None,
    params={"min_restarts": 2},
    conf=0.85,
    role=FindingRole.CONTRIBUTING,
)
STR012 = _qrule(
    "STR012",
    "Batches keep getting longer",
    "trigger-delay",
    "Trigger execution time grows batch over batch; batches will eventually exceed the trigger interval.",
    "Look for growing state, growing input per batch, or caching that accumulates across batches.",
    lambda ctx, a: (
        f"Trigger execution grows ~{a.trigger_slope_ms:.0f} ms per batch (last {fmt_ms(a.trigger_last_ms)}, median {fmt_ms(a.trigger_median_ms)})."
        if a.trigger_slope_ms
        and a.trigger_median_ms
        and a.trigger_last_ms
        and a.trigger_slope_ms > 0
        and a.trigger_last_ms >= float(ctx.param("factor")) * a.trigger_median_ms
        else None
    ),
    params={"factor": 2.0},
    conf=0.6,
)
STR013 = _qrule(
    "STR013",
    "Late rows dropped by the watermark",
    "late-data-dropped",
    "Stateful operators dropped rows that arrived later than the watermark allows. This is data loss by design.",
    "Widen the watermark delay if these rows matter, or route late data separately.",
    lambda ctx, a: (
        f"{a.rows_dropped_by_watermark:.0f} row(s) dropped as late." if a.rows_dropped_by_watermark > 0 else None
    ),
    sev=Severity.LOW,
    conf=0.9,
    role=FindingRole.OBSERVATION,
)
STR014 = _qrule(
    "STR014",
    "Processing and sink dominate batch time",
    "sink-bottleneck",
    "addBatch (processing plus the sink write) took most of each trigger.",
    "Profile the batch's stages; for slow sinks, batch writes larger or parallelize foreachBatch work.",
    lambda ctx, a: (
        f"addBatch took {fmt_pct(a.duration_shares.get('addBatch'))} of trigger time."
        if a.bottleneck == "processing-and-sink" and (a.behind_fraction or 0) >= 0.3
        else None
    ),
    conf=0.55,
    role=FindingRole.CONTRIBUTING,
)
STR015 = _qrule(
    "STR015",
    "Source reads dominate batch time",
    "source-bottleneck",
    "Fetching offsets or data from the source took most of each trigger.",
    "Check source latency (Kafka broker load, object-store listing for file sources: use a file-notification source).",
    lambda ctx, a: (
        f"Source phases took {fmt_pct(a.duration_shares.get('getBatch', 0) + a.duration_shares.get('latestOffset', 0))} of trigger time."
        if a.bottleneck == "source"
        else None
    ),
    conf=0.6,
    role=FindingRole.CONTRIBUTING,
)
STR016 = _qrule(
    "STR016",
    "Measured source lag",
    "streaming-lag",
    "The source reports how far the query is behind the latest offsets (Kafka source metrics).",
    "Scale processing or reduce input; watch the offsets-behind metric fall.",
    lambda ctx, a: (
        "Source reports lag: "
        + ", ".join(f"{k.split(':')[-1]}={v:.0f}" for k, v in list(a.measured_lag.items())[:3])
        + "."
        if a.measured_lag and max(a.measured_lag.values()) >= float(ctx.param("min_offsets"))
        else None
    ),
    params={"min_offsets": 10000},
    conf=0.85,
)

STR006 = exception_rule(
    "STR006",
    "Checkpointed state incompatible with the query",
    kinds=("state-schema-incompatible",),
    hypothesis="checkpoint-incompatible",
    category=T,
    severity=Severity.CRITICAL,
    confidence=0.9,
    description="The query's stateful operators or state schema changed, so the existing checkpoint's state cannot be used.",
    remediation="Revert the incompatible change, or plan a migration to a new checkpoint location (state is lost). "
    "Never edit or delete checkpoint files in place.",
    verification="The query restarts on the checkpoint without state errors.",
    groups=("streaming",),
)
STR007 = exception_rule(
    "STR007",
    "Checkpoint unreadable or corrupt",
    kinds=("checkpoint-incompatible",),
    hypothesis="checkpoint-failure",
    category=T,
    severity=Severity.HIGH,
    confidence=0.8,
    description="Spark could not read or validate checkpoint metadata, offsets or state files.",
    remediation="Check storage consistency and permissions for the checkpoint location; restore it from backup if files are damaged.",
    verification="Offsets and commits logs read cleanly on restart.",
    groups=("streaming",),
)
STR008 = exception_rule(
    "STR008",
    "Kafka source unavailable",
    kinds=("kafka-unavailable",),
    hypothesis="kafka-unavailable",
    category=T,
    severity=Severity.HIGH,
    confidence=0.75,
    description="The query could not reach Kafka brokers, the topic, or lacked permission.",
    remediation="Check broker reachability, topic existence and ACLs from executors; review kafka.* security options.",
    verification="Consumers fetch offsets in the next batch.",
    groups=("streaming",),
)
STR009 = exception_rule(
    "STR009",
    "Kafka data expired before it was read",
    kinds=("kafka-offset-out-of-range",),
    hypothesis="kafka-data-loss",
    category=T,
    severity=Severity.HIGH,
    confidence=0.85,
    description="Offsets the query needed were deleted by Kafka retention (possible data loss).",
    remediation="Decide whether the loss is acceptable (failOnDataLoss=false), then raise retention or throughput to stop it recurring.",
    verification="No 'data may have been lost' errors.",
    groups=("streaming",),
)
STR010 = exception_rule(
    "STR010",
    "Streaming sink write failed",
    kinds=("foreach-batch-failure",),
    hypothesis="sink-failure",
    category=T,
    severity=Severity.HIGH,
    confidence=0.75,
    description="The sink or the foreachBatch function raised an error.",
    remediation="Fix the nested error; make foreachBatch idempotent (use batchId) so retries are safe.",
    verification="The batch commits.",
    groups=("streaming",),
)
