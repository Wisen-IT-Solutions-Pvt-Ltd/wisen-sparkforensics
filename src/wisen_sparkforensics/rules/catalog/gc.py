"""Garbage-collection rules (GC001-GC011)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from ...analyzers.gc import GCAnalysis
from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import fmt_ms, fmt_pct
from ..base import Rule, rule
from ..context import RuleContext

G = Category.MEMORY
DOC = "https://docs.oracle.com/en/java/javase/17/gctuning/"


def _gc_rule_evidence(ctx: RuleContext, a: GCAnalysis, n: int = 3) -> list[str | None]:
    return [ctx.gc_evidence(a.log, e) for e in a.log.longest[:n]] or [ctx.gc_evidence(a.log)]


@rule(
    "GC001",
    "High GC share of task time",
    category=G,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="Task metrics show the JVM spent a large share of task run time in garbage collection.",
    requires={"tasks"},
    hypothesis="gc-pressure",
    role=FindingRole.CONTRIBUTING,
    params={"max_ratio": 0.15, "min_run_ms": 60_000},
    remediation="Reduce live objects per task (smaller partitions, serialized caching, fewer wide rows) or raise executor heap.",
    verification="JVM GC Time / Executor Run Time falls below 10% per stage.",
    doc_refs=("https://spark.apache.org/docs/latest/tuning.html#garbage-collection-tuning",),
    groups=("gc",),
)
def gc_share(ctx: RuleContext) -> Iterator[Finding]:
    hot = [(k, r) for k, r in ctx.eventlog_gc.by_stage.items() if r >= float(ctx.param("max_ratio"))]
    st = [s for s in ctx.model.stages if s.key in dict(hot) and s.run_time_ms >= float(ctx.param("min_run_ms"))]
    if st:
        worst = max(st, key=lambda s: s.gc_ratio or 0)
        yield ctx.finding(
            f"stage {worst.key}",
            f"GC took {fmt_pct(worst.gc_ratio)} of task time in stage {worst.key} "
            f"({len(st)} stage(s) above {fmt_pct(float(ctx.param('max_ratio')))}).",
            evidence=[
                ctx.derive(
                    f"GC share of stage {s.key}: {fmt_pct(s.gc_ratio)}",
                    key=f"gc:{s.key}",
                    derived_from=[ctx.ev("app")],
                    time_ms=s.completion_ms,
                )
                for s in st[:5]
            ],
            components={"stage": worst.key},
        )


def _log_rule(
    rid: str,
    name: str,
    desc: str,
    *,
    hyp: str = "gc-pressure",
    role: FindingRole = FindingRole.CAUSE,
    conf: float = 0.7,
    sev: Severity = Severity.MEDIUM,
    params: dict[str, Any] | None = None,
    test: Callable[[RuleContext, GCAnalysis], bool] | None = None,
    summary: Callable[[RuleContext, GCAnalysis], str] | None = None,
    remediation: str = "",
) -> Rule:
    @rule(
        rid,
        name,
        category=G,
        severity=sev,
        confidence=conf,
        description=desc,
        requires={"gc"},
        hypothesis=hyp,
        role=role,
        params=params or {},
        remediation=remediation or "Reduce allocation and live data, or size the heap for the workload.",
        verification="Re-analyze the GC log of the rerun.",
        doc_refs=(DOC,),
        groups=("gc",),
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        for a in ctx.gc:
            if test is not None and summary is not None and test(ctx, a):
                role_name = ctx.inputs.gc_log_roles.get(a.log.name, "unknown process")
                yield ctx.finding(
                    f"{role_name} ({a.log.name})",
                    summary(ctx, a),
                    evidence=_gc_rule_evidence(ctx, a),  # type: ignore[operator]
                    components={"executor": role_name.split(":", 1)[1] if role_name.startswith("executor:") else None},
                )
                return

    return check


GC002 = _log_rule(
    "GC002",
    "Long GC pauses",
    "The GC log shows stop-the-world pauses long enough to delay tasks and heartbeats.",
    params={"long_pause_ms": 1000.0},
    test=lambda ctx, a: bool(a.long_pauses),
    summary=lambda ctx, a: (
        f"{len(a.long_pauses)} GC pause(s) of at least 1 s; longest {fmt_ms(a.pause_max)} ({a.log.longest[0].kind}, {a.log.longest[0].cause})."
    ),
)
GC003 = _log_rule(
    "GC003",
    "Frequent full GCs",
    "Full collections happened repeatedly; each scans the whole heap.",
    params={"max_per_min": 1.0},
    test=lambda ctx, a: (a.full_gc_per_min or 0) >= float(ctx.param("max_per_min")) and a.full_gc_count >= 3,
    summary=lambda ctx, a: f"{a.full_gc_count} full GCs ({a.full_gc_per_min:.1f}/min).",
)
GC004 = _log_rule(
    "GC004",
    "GC thrashing",
    "Back-to-back full GCs each reclaimed under 10% of the heap: live data nearly fills the heap.",
    hyp="executor-gc-overhead",
    conf=0.8,
    sev=Severity.HIGH,
    test=lambda ctx, a: bool(a.thrashing_runs),
    summary=lambda ctx, a: (
        f"{len(a.thrashing_runs)} run(s) of consecutive full GCs reclaiming under 10% (longest run {max(len(r) for r in a.thrashing_runs)})."
    ),
)
GC005 = _log_rule(
    "GC005",
    "Heap stays full after full GC",
    "After full collections the heap remained mostly occupied: the live set is close to the heap size.",
    hyp="executor-heap-oom",
    role=FindingRole.CONTRIBUTING,
    conf=0.65,
    params={"min_occupancy": 0.85},
    test=lambda ctx, a: (a.occupancy_after_full_median or 0) >= float(ctx.param("min_occupancy")),
    summary=lambda ctx, a: f"Median heap occupancy after full GC was {fmt_pct(a.occupancy_after_full_median)}.",
)
GC007 = _log_rule(
    "GC007",
    "Frequent humongous allocations (G1)",
    "G1 logged many humongous allocations (objects at least half a region), which fragment the heap.",
    role=FindingRole.CONTRIBUTING,
    conf=0.55,
    sev=Severity.LOW,
    params={"min_events": 10},
    test=lambda ctx, a: a.log.flags.get("humongous", 0) >= int(ctx.param("min_events")),
    summary=lambda ctx, a: f"{a.log.flags.get('humongous', 0)} humongous allocation event(s).",
    remediation="Raise -XX:G1HeapRegionSize so large arrays are not humongous, or avoid very large single records/buffers.",
)
GC008 = _log_rule(
    "GC008",
    "Evacuation failure / to-space exhausted",
    "G1 could not copy live objects during collection (to-space exhausted), a strong sign of a heap that is too full.",
    hyp="executor-heap-oom",
    role=FindingRole.CONTRIBUTING,
    conf=0.7,
    sev=Severity.HIGH,
    test=lambda ctx, a: a.log.flags.get("to-space-exhausted", 0) + a.log.flags.get("evacuation-failure", 0) > 0,
    summary=lambda ctx, a: (
        f"{a.log.flags.get('to-space-exhausted', 0) + a.log.flags.get('evacuation-failure', 0)} evacuation failure(s)."
    ),
)
GC009 = _log_rule(
    "GC009",
    "Very high allocation rate",
    "Objects were allocated very fast, forcing frequent young collections.",
    role=FindingRole.CONTRIBUTING,
    conf=0.5,
    sev=Severity.LOW,
    params={"min_mb_s": 1024.0},
    test=lambda ctx, a: (a.allocation_rate_mb_s or 0) >= float(ctx.param("min_mb_s")),
    summary=lambda ctx, a: f"Allocation rate about {a.allocation_rate_mb_s:.0f} MiB/s.",
    remediation="Look for per-row object creation in UDFs and RDD code; prefer built-in functions and columnar paths.",
)
GC010 = _log_rule(
    "GC010",
    "Concurrent collector could not keep up",
    "CMS concurrent mode failure, Shenandoah degenerated GC or ZGC allocation stalls: allocation outpaced the concurrent collector.",
    conf=0.7,
    sev=Severity.MEDIUM,
    test=lambda ctx, a: a.log.flags.get("concurrent-failure", 0) + a.log.flags.get("allocation-stall", 0) > 0,
    summary=lambda ctx, a: (
        f"{a.log.flags.get('concurrent-failure', 0)} concurrent failure(s), {a.log.flags.get('allocation-stall', 0)} allocation stall(s)."
    ),
)
GC011 = _log_rule(
    "GC011",
    "GC time fraction high (GC log)",
    "Pauses summed to a large fraction of the logged wall-clock window.",
    params={"max_fraction": 0.15},
    test=lambda ctx, a: (a.gc_time_fraction or 0) >= float(ctx.param("max_fraction")),
    summary=lambda ctx, a: f"GC pauses took {fmt_pct(a.gc_time_fraction)} of the {a.log.window_s or 0:.0f} s window.",
)


@rule(
    "GC006",
    "Long GC pause right before an executor was lost",
    category=G,
    severity=Severity.HIGH,
    confidence=0.7,
    description="A GC log of a lost executor shows a pause long enough to miss heartbeats shortly before the executor was removed.",
    requires={"gc", "executors"},
    hypothesis="gc-pressure",
    params={"window_ms": 300_000, "min_pause_ms": 5_000},
    remediation="Fix heap pressure on the executor (MEM001) so pauses stay well below spark.network.timeout.",
    verification="No long pauses precede executor removals in the rerun.",
    confidence_note="0.7 when the pause has wall-clock time and the executor is matched by name; times are corrected only by "
    "the clock-skew tolerance",
    groups=("gc", "executor"),
)
def pause_before_loss(ctx: RuleContext) -> Iterator[Finding]:
    for a in ctx.gc:
        role = ctx.inputs.gc_log_roles.get(a.log.name, "")
        if not role.startswith("executor:"):
            continue
        ex = ctx.model.executor(role.split(":", 1)[1])
        if ex is None or ex.removed_ms is None:
            continue
        hits = [
            e
            for e in a.log.longest
            if e.time_ms is not None
            and e.pause_ms >= float(ctx.param("min_pause_ms"))
            and ex.removed_ms - float(ctx.param("window_ms")) <= e.time_ms <= ex.removed_ms + ctx.skew_ms
        ]
        if hits:
            e = hits[0]
            yield ctx.finding(
                f"executor {ex.executor_id}",
                f"Executor {ex.executor_id} paused {fmt_ms(e.pause_ms)} for GC "
                f"{fmt_ms(ex.removed_ms - (e.time_ms or 0))} before it was removed ({ex.removed_reason or 'no reason'}).",
                evidence=[ctx.gc_evidence(a.log, e), ctx.ev(f"executor:{ex.executor_id}")],
                components={"executor": ex.executor_id},
            )
            return
