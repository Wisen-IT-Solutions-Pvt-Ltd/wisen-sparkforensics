"""Driver failure rules (DRV001-DRV013)."""

from __future__ import annotations

from collections.abc import Iterator

from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ..base import rule
from ..context import RuleContext
from ..helpers import exception_rule, fmt_bytes, fmt_ms, group_summary

D = Category.DRIVER


@rule(
    "DRV001",
    "Driver ran out of memory",
    category=Category.MEMORY,
    severity=Severity.CRITICAL,
    confidence=0.85,
    description="An OutOfMemoryError was raised in the driver process itself (driver log or driver-side exception), not inside a task.",
    requires={"exceptions"},
    hypothesis="driver-oom",
    remediation="Stop collecting large results to the driver (collect, toPandas, large broadcasts built on the driver), "
    "or raise spark.driver.memory and spark.driver.memoryOverhead.",
    verification="The driver completes; its peak heap (executor 'driver' metrics) stays below the limit.",
    contradiction="the OutOfMemoryError text appears only inside a task failure message (that is an executor OOM)",
    groups=("driver", "memory"),
    priority=10,
)
def driver_oom(ctx: RuleContext) -> Iterator[Finding]:
    groups = [
        g
        for g in ctx.exceptions.with_kind("jvm-heap-oom", "gc-overhead", "jvm-oom")
        if any(o.scope == "driver" and (o.source.startswith("log:") or o.source == "user") for o in g.occurrences)
        and not any(e.task for e in g.representative.chain())
    ]
    if groups:
        yield ctx.finding(
            "driver",
            f"Driver OutOfMemoryError: {group_summary(groups[0])}",
            evidence=[e for g in groups for e in ctx.group_evidence(g, 4)],
            confirming=True,
        )


DRV002 = exception_rule(
    "DRV002",
    "Results exceeded spark.driver.maxResultSize",
    kinds=("max-result-size",),
    hypothesis="driver-result-size",
    category=D,
    severity=Severity.HIGH,
    confidence=0.95,
    description="An action tried to return more serialized result data to the driver than spark.driver.maxResultSize allows.",
    remediation="Write results to storage instead of collecting them, aggregate first, or use toLocalIterator(). Raise "
    "maxResultSize only together with driver memory.",
    verification="The action completes, or is replaced by a write.",
    groups=("driver",),
    priority=10,
)


@rule(
    "DRV003",
    "Large results returned to the driver",
    category=D,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Tasks of a stage returned a large total result size to the driver, which the driver must hold in memory.",
    requires={"tasks"},
    hypothesis="result-size-anomaly",
    role=FindingRole.CONTRIBUTING,
    params={"min_total_bytes": 512 * 1024**2, "driver_fraction": 0.25},
    remediation="Collect less (aggregate, limit, write to storage).",
    verification="Result size per stage drops.",
    groups=("driver",),
)
def large_results(ctx: RuleContext) -> Iterator[Finding]:
    heap = ctx.memory.config.driver_heap or 0
    worst = None
    for st in ctx.model.stages:
        total = st.result_size.total or 0
        if total >= float(ctx.param("min_total_bytes")) or (
            heap and total >= heap * float(ctx.param("driver_fraction"))
        ):
            if worst is None or total > (worst.result_size.total or 0):
                worst = st
    if worst is not None:
        yield ctx.finding(
            f"stage {worst.key}",
            f"Tasks of stage {worst.key} returned {fmt_bytes(worst.result_size.total)} to the driver "
            f"(driver heap {fmt_bytes(heap) if heap else 'unknown'}).",
            evidence=[
                ctx.derive(
                    f"Total task result size of stage {worst.key}.",
                    key=f"res:{worst.key}",
                    derived_from=[ctx.ev(f"stage:{worst.key}"), ctx.ev("env")],
                )
            ],
            components={"stage": worst.key},
        )


@rule(
    "DRV004",
    "Application ended without a clean shutdown",
    category=D,
    severity=Severity.HIGH,
    confidence=0.5,
    description="The event log has no ApplicationEnd event while jobs or stages were still running. Either the application "
    "is still running, or the driver process stopped before it could log its end (crash, kill, OOM). Driver evidence "
    "after that point is missing, not absent.",
    requires={"events"},
    hypothesis="app-incomplete",
    role=FindingRole.SYMPTOM,
    remediation="Check whether the application is still running; if not, collect the driver's container exit status and stderr.",
    verification="Driver container exit reason is known.",
    groups=("driver", "evidence"),
)
def no_app_end(ctx: RuleContext) -> Iterator[Finding]:
    m = ctx.model
    if m.app.ended or not (m.jobs or m.stages):
        return
    open_jobs = [j for j in m.jobs if j.completion_ms is None]
    active = [s for s in m.stages if s.status == "ACTIVE"]
    if not open_jobs and not active:
        return
    yield ctx.finding(
        "driver",
        f"No ApplicationEnd event; {len(open_jobs)} job(s) and {len(active)} stage(s) never completed. "
        f"Last event at {m.diagnostics.last_event_ms}.",
        evidence=[ctx.ev("app")],
        attributes={"in_progress_marker": m.diagnostics.in_progress},
    )


@rule(
    "DRV005",
    "Listener bus dropped events",
    category=D,
    severity=Severity.MEDIUM,
    confidence=0.85,
    description="The driver's listener bus dropped events because a queue was full; the event log and UI miss those events.",
    requires={"logs"},
    hypothesis="listener-bus-overload",
    role=FindingRole.CONTRIBUTING,
    remediation="Raise spark.scheduler.listenerbus.eventqueue.capacity (and per-queue capacities), remove slow custom listeners.",
    verification="No 'Dropped N events' messages in the driver log.",
    groups=("driver", "evidence"),
)
def dropped_events(ctx: RuleContext) -> Iterator[Finding]:
    recs = ctx.log_records("listener-dropped")
    if recs:
        n = sum(int(r.signal_groups.get("listener-dropped", {}).get("n", 0)) for r in recs)
        yield ctx.finding(
            "listener bus",
            f"The listener bus dropped {n or 'some'} event(s) ({len(recs)} warning(s)).",
            evidence=[ctx.log_evidence(r) for r in recs[:5]],
            confirming=True,
        )


DRV006 = exception_rule(
    "DRV006",
    "SparkContext failed to initialize",
    kinds=("sparkcontext-init",),
    hypothesis="sparkcontext-init-failure",
    category=D,
    severity=Severity.CRITICAL,
    confidence=0.9,
    description="The session never started: SparkContext initialization failed.",
    remediation="Read the nested exception: invalid master URL, unavailable cluster manager, bad configuration value, "
    "missing jars or resources.",
    verification="spark-submit reaches 'SparkContext: Submitted application'.",
    groups=("driver",),
    priority=10,
)


@rule(
    "DRV007",
    "Driver GC pressure",
    category=D,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="The driver spent long periods in garbage collection (driver GC log or driver JVM metrics).",
    requires={"executors"},
    optional={"gc"},
    hypothesis="driver-gc-pressure",
    params={"max_major_gc_ms": 60_000, "long_pause_ms": 5_000},
    remediation="Reduce driver-side data (collected results, broadcast builds, large plans) or raise spark.driver.memory.",
    verification="Driver GC pauses stay short in the rerun.",
    groups=("driver", "gc"),
)
def driver_gc(ctx: RuleContext) -> Iterator[Finding]:
    drv = ctx.model.executor("driver")
    major = drv.peak_metrics.get("MajorGCTime") if drv else None
    gc_hits = [
        a
        for a in ctx.gc
        if ctx.inputs.gc_log_roles.get(a.log.name) == "driver"
        and a.pause_max
        and a.pause_max >= float(ctx.param("long_pause_ms"))
    ]
    if (major and major >= float(ctx.param("max_major_gc_ms")) and not ctx.model.is_local_mode) or gc_hits:
        parts = []
        if major:
            parts.append(f"driver major GC time {fmt_ms(major)}")
        if gc_hits:
            parts.append(f"driver GC pause up to {fmt_ms(gc_hits[0].pause_max)}")
        yield ctx.finding(
            "driver",
            "Driver GC pressure: " + "; ".join(parts) + ".",
            evidence=[ctx.ev("app")] + [ctx.gc_evidence(a.log, a.log.longest[0]) for a in gc_hits],
        )


DRV008 = exception_rule(
    "DRV008",
    "Broadcast relation too large",
    kinds=("broadcast-too-large",),
    hypothesis="broadcast-too-large",
    category=D,
    severity=Severity.HIGH,
    confidence=0.9,
    description="Spark refused or failed to broadcast a relation because of its size (8 GB / row-count limits).",
    remediation="Remove the broadcast hint or lower spark.sql.autoBroadcastJoinThreshold so the join uses a shuffle.",
    verification="The query plan uses SortMergeJoin or ShuffledHashJoin for that join.",
    groups=("driver", "sql"),
)


@rule(
    "DRV009",
    "Query plan too large or deep",
    category=D,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Code generation exceeded JVM method limits, the planner overflowed its stack, or a failing query had a very "
    "large plan (often built with withColumn/union in loops).",
    requires={"exceptions"},
    optional={"sql"},
    hypothesis="plan-complexity",
    params={"max_operators": 1000},
    remediation="Build columns in one select() instead of many withColumn calls, checkpoint long lineages, split the query.",
    verification="The plan shrinks and the error disappears.",
    groups=("driver", "sql"),
)
def plan_complexity(ctx: RuleContext) -> Iterator[Finding]:
    groups = ctx.exceptions.with_kind("codegen-too-large")
    so = [g for g in ctx.exceptions.with_kind("stack-overflow") if "driver" in g.scopes]
    big = [v for v in ctx.sql.executions if v.failed and v.operator_count >= int(ctx.param("max_operators"))]
    if not (groups or so or big):
        return
    parts = []
    if groups:
        parts.append("generated code exceeded the 64 KB method limit")
    if so:
        parts.append("the driver hit a StackOverflowError")
    if big:
        parts.append(f"failing SQL execution {big[0].execution.execution_id} has {big[0].operator_count} operators")
    yield ctx.finding(
        "query plan",
        "; ".join(parts).capitalize() + ".",
        evidence=[e for g in groups + so for e in ctx.group_evidence(g, 3)]
        + [ctx.ev(f"sql:{v.execution.execution_id}") for v in big[:3]],
    )


DRV011 = exception_rule(
    "DRV011",
    "Python driver lost its JVM (Py4J gateway)",
    kinds=("py4j-gateway",),
    hypothesis="py4j-gateway-lost",
    category=D,
    severity=Severity.CRITICAL,
    confidence=0.85,
    role=FindingRole.SYMPTOM,
    description="Py4J could not reach the JVM: the driver JVM process died or was killed while Python kept running.",
    remediation="Find why the driver JVM stopped (driver OOM, container kill); the Py4J error itself is a symptom.",
    verification="The driver JVM log shows a clean shutdown.",
    groups=("driver",),
)


@rule(
    "DRV012",
    "Driver RPC or network failures",
    category=Category.NETWORK,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="The driver log shows RPC timeouts or connection failures to executors or the cluster manager.",
    requires={"logs"},
    hypothesis="driver-network",
    remediation="Check driver host load and network; long driver GC pauses also cause RPC timeouts.",
    verification="No RPC timeouts in the driver log.",
    groups=("driver", "network"),
)
def driver_rpc(ctx: RuleContext) -> Iterator[Finding]:
    recs = ctx.log_records("rpc-timeout", {"driver"}) + ctx.log_records("connection", {"driver"})
    if len(recs) >= 2:
        yield ctx.finding(
            "driver",
            f"{len(recs)} RPC timeout or connection failure record(s) in the driver log.",
            evidence=[ctx.log_evidence(r) for r in recs[:5]],
        )


DRV013 = exception_rule(
    "DRV013",
    "SparkContext stopped while work was running",
    kinds=("sparkcontext-shutdown",),
    hypothesis="sparkcontext-shutdown",
    category=D,
    severity=Severity.HIGH,
    confidence=0.8,
    role=FindingRole.SYMPTOM,
    description="Jobs or stages were cancelled because the SparkContext shut down.",
    remediation="Find what stopped the context (driver failure, explicit spark.stop(), signal); this is usually a consequence.",
    verification="",
    groups=("driver",),
)


DRV014 = exception_rule(
    "DRV014",
    "Work was cancelled on purpose",
    kinds=("user-cancelled",),
    hypothesis="application-cancelled",
    category=Category.APPLICATION_CODE,
    severity=Severity.LOW,
    confidence=0.75,
    description="Jobs were cancelled by the application (cancelJobGroup, timeout logic) or a user (UI kill). Failures that "
    "follow from the cancellation are expected, not defects.",
    remediation="Confirm the cancellation was intended; if a timeout triggered it, see why the work was slow.",
    verification="",
    groups=("driver", "application"),
)
