"""Shuffle rules (SHF001-SHF013)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import fmt_bytes, fmt_pct
from ..base import rule
from ..context import RuleContext
from ..helpers import exception_rule

S = Category.SHUFFLE
DOC = "https://spark.apache.org/docs/latest/configuration.html#shuffle-behavior"


@rule(
    "SHF001",
    "Fetch failures after the source executor was lost",
    category=S,
    severity=Severity.HIGH,
    confidence=0.9,
    description="Reducers failed to fetch shuffle blocks from executors that had already been removed. The fetch failures "
    "are a consequence of the executor loss.",
    requires={"tasks", "executors"},
    hypothesis="fetch-failure-after-loss",
    role=FindingRole.SYMPTOM,
    remediation="Fix why executors were lost; keep shuffle data available across losses with the external shuffle service, "
    "shuffle tracking or decommission shuffle migration.",
    verification="No FetchFailed task ends in the rerun.",
    doc_refs=(DOC,),
    groups=("shuffle",),
)
def after_loss(ctx: RuleContext) -> Iterator[Finding]:
    cons = ctx.shuffle.consequential
    if cons:
        srcs = sorted({f.source_executor for f in cons if f.source_executor})
        yield ctx.finding(
            "shuffle",
            f"{len(cons)} fetch failure(s) targeted executor(s) {', '.join(srcs[:6])}, removed before the fetch.",
            evidence=[ctx.ev(f"task:{f.task.task_id}") for f in cons[:5]] + [ctx.ev(f"executor:{s}") for s in srcs[:5]],
            attributes={"source_executors": srcs},
        )


@rule(
    "SHF002",
    "Fetch failures while the source executor was alive",
    category=S,
    severity=Severity.HIGH,
    confidence=0.7,
    description="Fetches failed from executors that were still registered: network, shuffle service or disk problems on the source.",
    requires={"tasks", "executors"},
    hypothesis="shuffle-fetch-failure",
    remediation="Check the source hosts (disk errors, NIC, shuffle service health) and network timeouts "
    "(spark.shuffle.io.maxRetries, spark.shuffle.io.retryWait).",
    verification="No FetchFailed task ends in the rerun.",
    contradiction="the event log may lack the removal event if the listener bus dropped it",
    groups=("shuffle",),
)
def while_alive(ctx: RuleContext) -> Iterator[Finding]:
    init = ctx.shuffle.initiating
    if init:
        srcs = sorted({f.source_executor for f in init if f.source_executor})
        yield ctx.finding(
            "shuffle",
            f"{len(init)} fetch failure(s) from executor(s) {', '.join(srcs[:6])} that were still registered.",
            evidence=[ctx.ev(f"task:{f.task.task_id}") for f in init[:5]],
            attributes={"source_executors": srcs},
        )


SHF003 = exception_rule(
    "SHF003",
    "Shuffle map output missing",
    kinds=("missing-shuffle-output",),
    hypothesis="missing-shuffle-output",
    category=S,
    severity=Severity.HIGH,
    confidence=0.85,
    role=FindingRole.SYMPTOM,
    description="MetadataFetchFailedException: the driver had no location for some map outputs (lost with their executor).",
    remediation="Keep map outputs available across executor loss (external shuffle service, shuffle tracking, decommission migration).",
    verification="No MetadataFetchFailedException in the rerun.",
    groups=("shuffle",),
)
SHF004 = exception_rule(
    "SHF004",
    "External shuffle service unavailable",
    kinds=("shuffle-service-unavailable",),
    hypothesis="shuffle-service-failure",
    category=S,
    severity=Severity.HIGH,
    confidence=0.8,
    description="Connections to the external shuffle service (default port 7337) failed.",
    remediation="Check the NodeManager auxiliary service / shuffle service daemon on the named hosts.",
    verification="Shuffle service ports answer on all nodes.",
    groups=("shuffle",),
)
SHF009 = exception_rule(
    "SHF009",
    "Corrupt shuffle data",
    kinds=("shuffle-corruption",),
    hypothesis="shuffle-corruption",
    category=S,
    severity=Severity.HIGH,
    confidence=0.8,
    description="Shuffle blocks failed to decompress or checksum-verify.",
    remediation="Look for a common host (bad disk/memory/NIC); enable spark.shuffle.checksum.enabled (3.2+) to locate the cause.",
    verification="No corruption errors after excluding the suspect host.",
    groups=("shuffle",),
)


@rule(
    "SHF005",
    "Tasks waited long for shuffle data",
    category=S,
    severity=Severity.MEDIUM,
    confidence=0.65,
    description="Shuffle fetch wait time was a large share of task run time.",
    requires={"tasks"},
    hypothesis="shuffle-fetch-slow",
    params={"min_ratio": 0.3, "min_run_ms": 60_000},
    remediation="Check network bandwidth between executors and overloaded source executors; raise spark.reducer.maxSizeInFlight carefully.",
    verification="Fetch wait share drops below 10%.",
    groups=("shuffle", "performance"),
)
def fetch_wait(ctx: RuleContext) -> Iterator[Finding]:
    for st in sorted(ctx.model.stages, key=lambda s: -s.shuffle_fetch_wait_ms):
        if st.run_time_ms >= float(ctx.param("min_run_ms")) and st.shuffle_fetch_wait_ms / st.run_time_ms >= float(
            ctx.param("min_ratio")
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"Stage {st.key} waited {fmt_pct(st.shuffle_fetch_wait_ms / st.run_time_ms)} of task time for shuffle fetches.",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "SHF006",
    "Shuffle writes slow",
    category=S,
    severity=Severity.LOW,
    confidence=0.55,
    description="Shuffle write time was a large share of task run time (slow local disks or heavy spill during writes).",
    requires={"tasks"},
    hypothesis="shuffle-write-slow",
    params={"min_ratio": 0.4, "min_run_ms": 60_000},
    remediation="Use faster local disks (NVMe) for spark.local.dir, or reduce shuffle volume.",
    groups=("shuffle", "performance"),
)
def write_slow(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        w = st.shuffle_write_time_ns / 1e6
        if st.run_time_ms >= float(ctx.param("min_run_ms")) and w / st.run_time_ms >= float(ctx.param("min_ratio")):
            yield ctx.finding(
                f"stage {st.key}",
                f"Shuffle writes took {fmt_pct(w / st.run_time_ms)} of task time in stage {st.key}.",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "SHF007",
    "Shuffle partitions very uneven",
    category=S,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="Shuffle read per task varied enormously within a stage (a few huge partitions).",
    requires={"tasks"},
    hypothesis="shuffle-imbalance",
    role=FindingRole.CONTRIBUTING,
    params={"min_ratio": 10.0, "min_tasks": 8, "min_max_bytes": 256 * 1024**2},
    remediation="Investigate the partitioning key (see skew findings); enable AQE skew handling.",
    groups=("shuffle", "skew"),
)
def imbalance(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        d = st.shuffle_read_dist
        if (
            d.count >= int(ctx.param("min_tasks"))
            and d.p50
            and d.maximum
            and d.maximum >= float(ctx.param("min_max_bytes"))
            and d.maximum / d.p50 >= float(ctx.param("min_ratio"))
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"Largest shuffle read in stage {st.key} was {fmt_bytes(d.maximum)}, "
                f"{d.maximum / d.p50:.0f}x the median {fmt_bytes(d.p50)} (Gini {d.gini or 0:.2f}).",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "SHF008",
    "Same shuffle failed repeatedly",
    category=S,
    severity=Severity.MEDIUM,
    confidence=0.8,
    description="Fetch failures for the same shuffle dependency happened in several stage attempts.",
    requires={"tasks"},
    hypothesis="stage-retry",
    role=FindingRole.SYMPTOM,
    params={"min_attempts": 2},
    remediation="The map outputs keep getting lost; fix the underlying executor loss.",
    groups=("shuffle",),
)
def repeated_shuffle(ctx: RuleContext) -> Iterator[Finding]:
    by: dict[int, set[str]] = {}
    for f in ctx.shuffle.fetch_failures:
        if f.shuffle_id is not None:
            by.setdefault(f.shuffle_id, set()).add(f"{f.task.stage_id}.{f.task.stage_attempt}")
    rep = {k: v for k, v in by.items() if len(v) >= int(ctx.param("min_attempts"))}
    if rep:
        sid, atts = max(rep.items(), key=lambda kv: len(kv[1]))
        yield ctx.finding(
            f"shuffle {sid}",
            f"Shuffle {sid} failed in {len(atts)} stage attempts ({', '.join(sorted(atts))}).",
            evidence=ctx.evs(f"stage:{a}" for a in sorted(atts)) or [ctx.ev("app")],
        )


_CONN = re.compile(r"Connection refused|Connection reset|timed out|Failed to connect|No route to host", re.I)


@rule(
    "SHF010",
    "Fetch failures caused by connection errors",
    category=Category.NETWORK,
    severity=Severity.MEDIUM,
    confidence=0.65,
    description="Fetch failure messages show connection errors to live source executors.",
    requires={"tasks"},
    hypothesis="block-transfer-failure",
    remediation="Check network stability between nodes; raise spark.shuffle.io.maxRetries / retryWait for flaky networks.",
    groups=("shuffle", "network"),
)
def conn_errors(ctx: RuleContext) -> Iterator[Finding]:
    hits = [
        f
        for f in ctx.shuffle.initiating
        if _CONN.search(f.task.description or "") or _CONN.search(f.task.stack_trace or "")
    ]
    if hits:
        yield ctx.finding(
            "shuffle",
            f"{len(hits)} fetch failure(s) were connection errors.",
            evidence=[ctx.ev(f"task:{f.task.task_id}") for f in hits[:5]],
        )


@rule(
    "SHF011",
    "Too few shuffle partitions for the data volume",
    category=Category.CONFIGURATION,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Shuffle stages read a very large amount of data per task on average.",
    requires={"tasks"},
    hypothesis="shuffle-partitions-too-few",
    role=FindingRole.CONTRIBUTING,
    params={"max_bytes_per_task": 1024**3},
    remediation="Raise spark.sql.shuffle.partitions, or let AQE choose (spark.sql.adaptive.coalescePartitions.initialPartitionNum high).",
    groups=("shuffle", "configuration"),
)
def too_few(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        n = st.tasks_ended or st.num_tasks
        if n and st.shuffle_read_bytes / n >= float(ctx.param("max_bytes_per_task")):
            yield ctx.finding(
                f"stage {st.key}",
                f"Stage {st.key} read {fmt_bytes(st.shuffle_read_bytes / n)} of shuffle data per task "
                f"({n} tasks, spark.sql.shuffle.partitions={ctx.conf('spark.sql.shuffle.partitions') or '200 (default)'}).",
                evidence=[ctx.ev("env") or ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "SHF012",
    "Many tiny shuffle partitions",
    category=Category.PERFORMANCE,
    severity=Severity.LOW,
    confidence=0.55,
    description="A shuffle stage ran thousands of tasks that each read very little data, so scheduling overhead dominates.",
    requires={"tasks"},
    hypothesis="shuffle-partitions-too-many",
    params={"min_tasks": 2000, "max_bytes_per_task": 1024**2},
    remediation="Lower spark.sql.shuffle.partitions or enable AQE partition coalescing.",
    groups=("shuffle", "performance"),
)
def too_many(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        n = st.tasks_ended
        if (
            n >= int(ctx.param("min_tasks"))
            and st.shuffle_read_bytes > 0
            and st.shuffle_read_bytes / n <= float(ctx.param("max_bytes_per_task"))
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"Stage {st.key} ran {n} tasks reading {fmt_bytes(st.shuffle_read_bytes / n)} each.",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "SHF013",
    "Dynamic allocation without shuffle preservation",
    category=Category.CONFIGURATION,
    severity=Severity.MEDIUM,
    confidence=0.65,
    description="Dynamic allocation is on, but neither the external shuffle service nor shuffle tracking is, and fetch "
    "failures followed executor removals.",
    requires={"environment", "tasks"},
    hypothesis="conflicting-config",
    role=FindingRole.CONTRIBUTING,
    remediation="Enable spark.shuffle.service.enabled or spark.dynamicAllocation.shuffleTracking.enabled.",
    groups=("shuffle", "configuration"),
)
def da_no_shuffle(ctx: RuleContext) -> Iterator[Finding]:
    if not ctx.conf_bool("spark.dynamicAllocation.enabled", False):
        return
    if (
        ctx.conf_bool("spark.shuffle.service.enabled", False)
        or (ctx.conf("spark.dynamicAllocation.shuffleTracking.enabled") or "").lower() == "true"
    ):
        return
    if ctx.conf("spark.dynamicAllocation.shuffleTracking.enabled") is None:
        return  # Spark's default for shuffle tracking differs by version; only explicit false counts
    if ctx.shuffle.consequential:
        yield ctx.finding(
            "configuration",
            "Dynamic allocation released executors whose shuffle output was later needed.",
            evidence=[ctx.ev("env")] + [ctx.ev(f"task:{f.task.task_id}") for f in ctx.shuffle.consequential[:3]],
        )
