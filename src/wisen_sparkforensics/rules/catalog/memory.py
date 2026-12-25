"""Memory forensics rules (MEM001-MEM015)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...exception_intelligence.analyzer import ExceptionGroup
from ...models.common import Category, Complexity, FindingRole, RiskLevel, Severity
from ...models.findings import Finding
from ...utils.stats import is_monotonic_increasing
from ..base import rule
from ..context import RuleContext
from ..helpers import exception_rule, fmt_bytes, fmt_pct

M = Category.MEMORY
DOC_TUNING = "https://spark.apache.org/docs/latest/tuning.html#memory-management-overview"
DOC_CONF = "https://spark.apache.org/docs/latest/configuration.html#application-properties"


def _heap_contradiction(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any] | None:
    """Observed heap peaks far below the limit on the failing executors argue against heap exhaustion."""
    low = []
    for exid in spec["attributes"]["executors"]:
        view = ctx.memory.executor(exid)
        if view is not None and view.heap_ratio is not None and view.heap_ratio < 0.5:
            low.append((exid, view.heap_ratio))
    if low:
        eid = ctx.derive(
            f"Observed heap peaks on executors {', '.join(e for e, _ in low[:5])} stayed below 50% of the heap limit "
            "(sampled at heartbeats; short spikes can be missed).",
            key="heap-low:" + ",".join(e for e, _ in low),
            derived_from=[ctx.ev("env")],
            attributes={"ratios": dict(low[:20])},
        )
        spec["contradicting"].append(eid)
        spec["confidence"] *= 0.85
    return spec


MEM001 = exception_rule(
    "MEM001",
    "Executor heap exhausted (OutOfMemoryError: Java heap space)",
    kinds=("jvm-heap-oom",),
    hypothesis="executor-heap-oom",
    category=M,
    severity=Severity.CRITICAL,
    confidence=0.85,
    scope="executor",
    refine=_heap_contradiction,
    description="Tasks failed with java.lang.OutOfMemoryError: Java heap space on executors.",
    remediation="Lower memory needed per task: more partitions (spark.sql.shuffle.partitions, repartition), avoid "
    "collect_list/collect_set on large groups, broadcast smaller tables. If the data per task cannot shrink, raise "
    "spark.executor.memory or lower spark.executor.cores so each task gets more heap.",
    verification="Rerun the failing stage; confirm the same partitions finish and peak JVMHeapMemory stays below the limit.",
    prevention="Alert on peak heap above 85% of spark.executor.memory per stage.",
    expected_effect="Tasks get more heap per task or need less of it, removing the OOM.",
    doc_refs=(DOC_TUNING,),
    complexity=Complexity.MEDIUM,
    groups=("memory",),
    priority=10,
)

MEM002 = exception_rule(
    "MEM002",
    "GC overhead limit exceeded",
    kinds=("gc-overhead",),
    hypothesis="executor-gc-overhead",
    category=M,
    severity=Severity.CRITICAL,
    confidence=0.85,
    description="The JVM gave up because more than 98% of time went to garbage collection while freeing under 2% of heap.",
    remediation="Treat as heap exhaustion: reduce live data per task or raise heap. Disabling the check "
    "(-XX:-UseGCOverheadLimit) only delays the failure.",
    verification="Rerun with the change and check that GC time per task drops (task metric JVM GC Time).",
    doc_refs=(DOC_TUNING,),
    groups=("memory", "gc"),
    priority=10,
)

MEM003 = exception_rule(
    "MEM003",
    "Off-heap, direct or metaspace memory exhausted",
    kinds=("direct-memory-oom", "metaspace-oom"),
    hypothesis="executor-offheap-oom",
    category=M,
    severity=Severity.HIGH,
    confidence=0.8,
    description="An OutOfMemoryError for direct buffers or metaspace, which spark.executor.memory does not cover.",
    remediation="Raise spark.executor.memoryOverhead (direct buffers live outside the heap). For metaspace, set "
    "-XX:MaxMetaspaceSize in spark.executor.extraJavaOptions and reduce generated classes.",
    verification="Rerun and confirm no OutOfMemoryError for direct buffer memory or metaspace.",
    groups=("memory",),
    priority=10,
)

MEM004 = exception_rule(
    "MEM004",
    "Container killed for exceeding its memory limit (Spark's record)",
    kinds=("container-memory-kill",),
    hypothesis="container-memory-limit",
    category=M,
    severity=Severity.CRITICAL,
    confidence=0.92,
    description="Spark recorded that the cluster manager killed an executor container for exceeding memory limits "
    "(YARN 'exceeding physical memory limits', Kubernetes OOMKilled).",
    remediation="The process total (heap + off-heap + Python workers + native) exceeded heap + overhead. Raise "
    "spark.executor.memoryOverhead (or memoryOverheadFactor); for PySpark also set spark.executor.pyspark.memory. "
    "Raising spark.executor.memory alone does not help when the excess is off-heap.",
    verification="Rerun; confirm no container is killed and compare ProcessTreeJVMRSSMemory + ProcessTreePythonRSSMemory "
    "with heap + overhead.",
    prevention="Size overhead from observed process RSS; keep 10-20% headroom.",
    doc_refs=(
        "https://spark.apache.org/docs/latest/running-on-yarn.html",
        "https://spark.apache.org/docs/latest/running-on-kubernetes.html",
    ),
    groups=("memory", "executor"),
    priority=5,
)

MEM010 = exception_rule(
    "MEM010",
    "Operator could not acquire execution memory",
    kinds=("unified-memory-acquire",),
    hypothesis="execution-memory-shortage",
    category=M,
    severity=Severity.HIGH,
    confidence=0.8,
    description="SparkOutOfMemoryError: an operator (sort, aggregation, join) could not get execution memory and could not spill enough.",
    remediation="Increase partitions so each task holds less, or raise executor memory; check for skewed keys feeding the operator.",
    verification="Rerun and confirm the operator completes; spill may rise, which is expected.",
    groups=("memory",),
)


def _python_rss(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any] | None:
    """Python RSS near spark.executor.pyspark.memory corroborates a Python memory failure."""
    limit = ctx.memory.config.pyspark_memory
    peaks = {v.executor_id: v.python_rss_peak for v in ctx.memory.executors if v.python_rss_peak}
    if limit and peaks and max(peaks.values()) >= 0.9 * limit:
        spec["evidence"].append(
            ctx.derive(
                f"Python worker RSS peaked at {fmt_bytes(max(peaks.values()))}, near spark.executor.pyspark.memory={fmt_bytes(limit)}.",
                key="python-rss",
                derived_from=[ctx.ev("env")],
                attributes={"peaks": peaks},
            )
        )
        spec["confidence"] = min(0.95, spec["confidence"] + 0.05)
    return spec


MEM005 = exception_rule(
    "MEM005",
    "Python worker memory exhausted",
    kinds=("python-worker-memory",),
    hypothesis="python-worker-memory",
    category=M,
    severity=Severity.HIGH,
    confidence=0.8,
    refine=_python_rss,
    description="Python workers raised MemoryError or exceeded spark.executor.pyspark.memory.",
    remediation="Process smaller batches in pandas UDFs (spark.sql.execution.arrow.maxRecordsPerBatch), avoid toPandas "
    "inside UDFs, and set spark.executor.pyspark.memory with matching memoryOverhead.",
    verification="Rerun and compare ProcessTreePythonRSSMemory with the configured limit.",
    groups=("memory", "python"),
)


@rule(
    "MEM006",
    "Executor heap peaked near its limit",
    category=M,
    severity=Severity.MEDIUM,
    confidence=0.55,
    description="Observed peak JVM heap reached most of spark.executor.memory on executors that failed tasks or were lost.",
    requires={"executors", "environment"},
    hypothesis="executor-heap-oom",
    role=FindingRole.CONTRIBUTING,
    params={"min_ratio": 0.9},
    remediation="Give tasks more heap or reduce data per task (see MEM001).",
    verification="Compare peak heap after the change; it should stay below ~80% of the limit.",
    confidence_note="0.55; +0.2 when an OutOfMemoryError was also observed",
    contradiction="peak sampled at heartbeat intervals; GC may have reclaimed most of it immediately",
    groups=("memory",),
)
def heap_near_limit(ctx: RuleContext) -> Iterator[Finding]:
    hot = []
    for v in ctx.memory.executors:
        if v.heap_ratio is None or v.heap_ratio < float(ctx.param("min_ratio")) or v.executor_id == "driver":
            continue
        ex = ctx.model.executor(v.executor_id)
        if ex is not None and (ex.tasks_failed or ex.removed_ms is not None):
            hot.append((v, ex))
    if not hot:
        return
    oom = bool(ctx.exceptions.with_kind("jvm-heap-oom", "gc-overhead"))
    ids = ", ".join(v.executor_id for v, _ in hot[:6])
    yield ctx.finding(
        f"executors {ids}",
        f"Peak heap reached {max(v.heap_ratio or 0 for v, _ in hot):.0%} of the limit on {len(hot)} failing or lost executor(s) ({ids}).",
        evidence=[ctx.ev(f"executor:{ex.executor_id}") for _, ex in hot] + [ctx.ev("env")],
        confidence=0.75 if oom else 0.55,
        attributes={"executors": {v.executor_id: round(v.heap_ratio or 0, 3) for v, _ in hot}},
    )


@rule(
    "MEM007",
    "Process memory exceeded the container estimate",
    category=M,
    severity=Severity.HIGH,
    confidence=0.6,
    description="Observed process RSS (JVM + Python + other) exceeded heap + memoryOverhead (+ pyspark memory), the size "
    "the cluster manager enforces.",
    requires={"executors", "environment"},
    hypothesis="container-memory-limit",
    params={"min_ratio": 1.0},
    remediation="Raise spark.executor.memoryOverhead to cover observed RSS beyond the heap.",
    verification="After the change, peak RSS should stay below the container size with headroom.",
    contradiction="ProcessTree metrics need spark.executor.processTreeMetrics.enabled=true; without them this rule is silent",
    groups=("memory",),
)
def rss_over_container(ctx: RuleContext) -> Iterator[Finding]:
    limit = ctx.memory.config.container_estimate
    if not limit:
        return
    over = [v for v in ctx.memory.executors if v.process_rss and v.process_rss >= limit * float(ctx.param("min_ratio"))]
    if not over:
        return
    worst = max(over, key=lambda v: v.process_rss or 0)
    yield ctx.finding(
        f"executor {worst.executor_id}",
        f"Process RSS reached {fmt_bytes(worst.process_rss)} on executor {worst.executor_id}, above the estimated container "
        f"size {fmt_bytes(limit)} (heap {fmt_bytes(ctx.memory.config.executor_heap)} + overhead "
        f"{fmt_bytes(ctx.memory.config.executor_overhead)}).",
        evidence=[ctx.ev(f"executor:{v.executor_id}") for v in over] + [ctx.ev("env")],
        components={"executor": worst.executor_id},
        attributes={"rss": {v.executor_id: v.process_rss for v in over}, "container_estimate": limit},
    )


@rule(
    "MEM008",
    "Heavy spill to disk",
    category=M,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="Stages spilled a large amount of data to disk relative to what they read.",
    requires={"tasks"},
    hypothesis="spill-pressure",
    role=FindingRole.CONTRIBUTING,
    params={"min_spill_bytes": 1024**3, "min_ratio": 0.5},
    remediation="Increase partitions for the spilling stage or give executors more memory per core.",
    verification="Disk Bytes Spilled for the stage should drop after the change.",
    groups=("memory", "performance"),
)
def heavy_spill(ctx: RuleContext) -> Iterator[Finding]:
    worst = [
        s
        for s in ctx.memory.stages
        if s.spill_disk >= float(ctx.param("min_spill_bytes")) and (s.spill_ratio or 0) >= float(ctx.param("min_ratio"))
    ]
    if not worst:
        return
    worst.sort(key=lambda s: -s.spill_disk)
    top = worst[0]
    yield ctx.finding(
        f"stage {top.stage}",
        f"{len(worst)} stage(s) spilled heavily; stage {top.stage} spilled {fmt_bytes(top.spill_disk)} to disk "
        f"({fmt_pct(top.spill_ratio)} of its input).",
        evidence=[
            ctx.derive(
                f"Stage {s.stage} spilled {fmt_bytes(s.spill_disk)} to disk.",
                key=f"spill:{s.stage}",
                derived_from=[ctx.ev(f"stage:{s.stage}")],
                time_ms=s.time_ms,
                components={"stage": s.stage},
            )
            for s in worst[:5]
        ],
        components={"stage": top.stage},
        attributes={"stages": {s.stage: s.spill_disk for s in worst[:20]}},
    )


@rule(
    "MEM009",
    "Memory failures concentrated on skewed partitions",
    category=Category.DATA_SKEW,
    severity=Severity.HIGH,
    confidence=0.7,
    description="Out-of-memory failures happened in a stage whose slowest tasks read far more data than the median task.",
    requires={"tasks", "exceptions"},
    hypothesis="skew-induced-oom",
    remediation="Fix the skew (salting hot keys, AQE skew join, filtering null keys) rather than only adding memory.",
    verification="After the fix, the largest task's input should be within a few times the median.",
    groups=("memory", "skew"),
)
def skew_oom(ctx: RuleContext) -> Iterator[Finding]:
    groups = ctx.exceptions.with_kind("jvm-heap-oom", "gc-overhead", "container-memory-kill", "unified-memory-acquire")
    stages = {s for g in groups for s in g.stages}
    for key in sorted(stages):
        stats = ctx.skew.stats_for(key)
        if stats is None:
            st = ctx.model.stage(int(key.split(".")[0]), int(key.split(".")[1]))
            prev = [s for s in ctx.skew.skewed() if st is not None and s.stage.stage_id == st.stage_id]
            stats = prev[0] if prev else None
        if stats is not None and stats.verdict in ("data-skew", "uneven-input"):
            yield ctx.finding(
                f"stage {key}",
                f"Memory failures in stage {key}, whose slowest tasks read {stats.slow_data_ratio or 0:.1f}x the median "
                f"{stats.data_metric}.",
                evidence=[ctx.ev(f"stage:{key}"), *[e for g in groups for e in ctx.group_evidence(g, 3)]],
                components={"stage": key},
                attributes={"slow_data_ratio": stats.slow_data_ratio, "max_to_median": stats.max_to_median},
            )
            return


@rule(
    "MEM011",
    "Steadily growing heap (possible leak)",
    category=M,
    severity=Severity.MEDIUM,
    confidence=0.35,
    description="Peak executor heap rose at every stage for a long-running application. This is consistent with a leak "
    "or growing caches; it is not proof (no heap profile is collected).",
    requires={"tasks"},
    hypothesis="memory-leak-suspected",
    params={"min_stages": 6, "min_duration_ms": 3_600_000},
    remediation="Take heap histograms at two points on a test run (jmap -histo:live) to confirm, then look for "
    "unpersisted caches, growing broadcast variables or static collections.",
    verification="Heap after full GC should stop growing between batches or stages.",
    confidence_note="fixed low confidence: correlation with time only",
    groups=("memory",),
)
def heap_growth(ctx: RuleContext) -> Iterator[Finding]:
    tl = ctx.memory.heap_timeline()
    dur = ctx.model.app.duration_ms or (
        (ctx.model.diagnostics.last_event_ms or 0) - (ctx.model.diagnostics.first_event_ms or 0)
    )
    if len(tl) < int(ctx.param("min_stages")) or (dur or 0) < float(ctx.param("min_duration_ms")):
        return
    values = [v for _, v in sorted(tl)]
    if (
        is_monotonic_increasing(values, tolerance=0.02, min_points=int(ctx.param("min_stages")))
        and values[-1] >= 1.5 * values[0]
    ):
        yield ctx.finding(
            "executors",
            f"Peak heap grew from {fmt_bytes(values[0])} to {fmt_bytes(values[-1])} across {len(values)} stages.",
            evidence=[
                ctx.derive(
                    "Per-stage executor heap peaks in time order.",
                    key="heap-growth",
                    derived_from=[ctx.ev("app")],
                    attributes={"series": values[:200]},
                )
            ],
        )


@rule(
    "MEM012",
    "Large broadcast relative to executor memory",
    category=M,
    severity=Severity.MEDIUM,
    confidence=0.55,
    description="A broadcast relation used a large share of executor heap; every executor holds a full copy.",
    requires={"sql", "environment"},
    hypothesis="broadcast-memory-pressure",
    role=FindingRole.CONTRIBUTING,
    params={"min_fraction": 0.2, "min_bytes": 512 * 1024**2},
    remediation="Lower spark.sql.autoBroadcastJoinThreshold or remove broadcast hints for this join.",
    verification="The join should run as a sort-merge or shuffled-hash join and memory failures should stop.",
    groups=("memory", "sql"),
)
def large_broadcast(ctx: RuleContext) -> Iterator[Finding]:
    size = ctx.memory.broadcast_bytes_max
    heap = ctx.memory.config.executor_heap
    if not size or size < float(ctx.param("min_bytes")):
        return
    if heap and size < heap * float(ctx.param("min_fraction")):
        return
    mem_fail = bool(
        ctx.exceptions.with_kind("jvm-heap-oom", "gc-overhead", "container-memory-kill", "broadcast-too-large")
    )
    yield ctx.finding(
        "broadcast",
        f"A broadcast exchange carried {fmt_bytes(size)}"
        + (f" ({size / heap:.0%} of executor heap)." if heap else "."),
        evidence=[
            ctx.derive(
                f"Largest BroadcastExchange data size {fmt_bytes(size)}.", key="bcast", derived_from=[ctx.ev("env")]
            )
        ],
        confidence=0.7 if mem_fail else 0.45,
    )


@rule(
    "MEM013",
    "Storage memory full on executors",
    category=M,
    severity=Severity.LOW,
    confidence=0.5,
    description="Cached blocks filled almost all storage memory, which forces evictions and recomputation and squeezes execution memory.",
    requires={"executors"},
    hypothesis="cache-memory-pressure",
    role=FindingRole.CONTRIBUTING,
    params={"min_ratio": 0.9},
    remediation="Unpersist DataFrames that are no longer used, cache with MEMORY_AND_DISK_SER, or cache less.",
    verification="Storage memory use should drop and evictions stop.",
    groups=("memory",),
)
def storage_full(ctx: RuleContext) -> Iterator[Finding]:
    full = []
    for ex in ctx.model.executors:
        used = (ex.peak_metrics.get("OnHeapStorageMemory") or 0) + (ex.peak_metrics.get("OffHeapStorageMemory") or 0)
        if ex.max_storage_memory and used >= ex.max_storage_memory * float(ctx.param("min_ratio")):
            full.append(ex)
    if full:
        yield ctx.finding(
            f"executors {', '.join(e.executor_id for e in full[:5])}",
            f"Storage memory reached its maximum on {len(full)} executor(s).",
            evidence=[ctx.ev(f"executor:{e.executor_id}") for e in full] or [ctx.ev("app")],
        )


@rule(
    "MEM014",
    "Little heap per concurrent task",
    category=Category.CONFIGURATION,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Executor heap divided by executor cores leaves little memory per running task while memory failures occurred.",
    requires={"environment", "exceptions"},
    hypothesis="insufficient-memory-config",
    role=FindingRole.CONTRIBUTING,
    params={"min_heap_per_core": 1024**3},
    remediation="Lower spark.executor.cores or raise spark.executor.memory so each task has more heap.",
    verification="Memory failures should stop at the same partition count.",
    risk=RiskLevel.LOW,
    groups=("memory", "configuration"),
)
def heap_per_core(ctx: RuleContext) -> Iterator[Finding]:
    hpc = ctx.memory.config.heap_per_core
    if hpc is None or hpc >= float(ctx.param("min_heap_per_core")):
        return
    if not ctx.exceptions.with_kind("jvm-heap-oom", "gc-overhead", "unified-memory-acquire", "container-memory-kill"):
        return
    yield ctx.finding(
        "configuration",
        f"Each of {ctx.memory.config.executor_cores} concurrent tasks gets about {fmt_bytes(hpc)} of heap "
        f"(spark.executor.memory={ctx.conf('spark.executor.memory')}, spark.executor.cores={ctx.conf('spark.executor.cores')}).",
        evidence=[ctx.ev("env")],
    )


@rule(
    "MEM015",
    "Unified memory fraction lowered",
    category=Category.CONFIGURATION,
    severity=Severity.LOW,
    confidence=0.5,
    description="spark.memory.fraction is set well below its default (0.6) while memory failures or heavy spill occurred.",
    requires={"environment"},
    hypothesis="insufficient-memory-config",
    role=FindingRole.CONTRIBUTING,
    params={"max_fraction": 0.5},
    remediation="Return spark.memory.fraction to the default unless a documented reason exists.",
    verification="Spill and memory failures should decrease.",
    groups=("memory", "configuration"),
)
def low_fraction(ctx: RuleContext) -> Iterator[Finding]:
    frac = ctx.memory.config.memory_fraction
    if frac >= float(ctx.param("max_fraction")):
        return
    pressure = (
        bool(ctx.exceptions.with_kind("jvm-heap-oom", "unified-memory-acquire"))
        or ctx.memory.total_disk_spill > 1024**3
    )
    if pressure:
        yield ctx.finding(
            "configuration",
            f"spark.memory.fraction={frac} leaves less memory for execution and storage.",
            evidence=[ctx.ev("env")],
        )
