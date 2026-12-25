"""Executor failure rules (EXEC001-EXEC016)."""

from __future__ import annotations

from collections.abc import Iterator

from ...analyzers.executor import ExecutorView
from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import fmt_ms
from ..base import rule
from ..context import RuleContext
from ..helpers import exception_rule

E = Category.EXECUTOR
DOC_DA = "https://spark.apache.org/docs/latest/job-scheduling.html#dynamic-resource-allocation"
DOC_DECOM = "https://spark.apache.org/docs/latest/configuration.html#spark-decommission"


def _lost(ctx: RuleContext, *kinds: str) -> list[ExecutorView]:
    return [v for v in ctx.executors.lost() if v.removal is not None and v.removal.kind in kinds]


def _ev(ctx: RuleContext, views: list[ExecutorView]) -> list[str | None]:
    out: list[str | None] = [ctx.ev(f"executor:{v.id}") for v in views]
    for v in views:
        out += [ctx.platform_evidence(e) for e in v.platform_events[:2]]
    return out


@rule(
    "EXEC001",
    "Executors lost while running tasks",
    category=E,
    severity=Severity.HIGH,
    confidence=0.9,
    description="Executors were removed unexpectedly while tasks were running on them, and those tasks failed with "
    "ExecutorLostFailure. This establishes the loss, not its cause.",
    requires={"executors"},
    hypothesis="executor-loss",
    role=FindingRole.SYMPTOM,
    remediation="Find why the executors stopped: see the related memory, heartbeat, preemption and node findings, or collect "
    "the cluster manager's container/pod records for these executors.",
    verification="A rerun should finish without ExecutorLostFailure once the cause is fixed.",
    groups=("executor",),
    priority=20,
)
def executor_lost(ctx: RuleContext) -> Iterator[Finding]:
    lost = [v for v in ctx.executors.unexpected() if v.lost_tasks or v.executor.tasks_running_at_removal]
    if not lost:
        return
    kinds = sorted({v.removal.kind for v in lost if v.removal})
    yield ctx.finding(
        f"executors {', '.join(v.id for v in lost[:6])}",
        f"{len(lost)} executor(s) were lost with tasks running ({sum(v.lost_tasks for v in lost)} task attempt(s) failed "
        f"with ExecutorLostFailure). Recorded removal kinds: {', '.join(kinds)}.",
        evidence=_ev(ctx, lost)
        + [ctx.ev(f"task:{t.task_id}") for t in ctx.model.task_failures if t.reason == "ExecutorLostFailure"][:5],
        attributes={"executors": [v.id for v in lost], "removal_kinds": kinds},
    )


@rule(
    "EXEC002",
    "Executor heartbeat timeout",
    category=E,
    severity=Severity.HIGH,
    confidence=0.85,
    description="The driver removed executors because their heartbeats stopped arriving.",
    requires={"executors"},
    optional={"logs", "gc"},
    hypothesis="executor-heartbeat-timeout",
    remediation="Look for what stopped the heartbeats: long GC pauses (GC logs), an overloaded host, or a network partition. "
    "Raise spark.network.timeout only after ruling those out.",
    verification="No 'heartbeat timed out' removals in the rerun; GC pause maxima well below spark.network.timeout.",
    groups=("executor", "network"),
    priority=20,
)
def heartbeat_timeout(ctx: RuleContext) -> Iterator[Finding]:
    lost = _lost(ctx, "heartbeat-timeout")
    recs = ctx.log_records("no-heartbeat")
    if not lost and not recs:
        return
    yield ctx.finding(
        "executors",
        f"{len(lost) or len(recs)} executor(s) were removed after missed heartbeats"
        + (
            f" (spark.network.timeout={ctx.conf('spark.network.timeout') or '120s default'})."
            if ctx.has("environment")
            else "."
        ),
        evidence=_ev(ctx, lost) + [ctx.log_evidence(r) for r in recs[:3]],
        confirming=bool(lost),
        attributes={"executors": [v.id for v in lost]},
    )


@rule(
    "EXEC003",
    "Executors killed with SIGKILL (exit 137), reason not recorded",
    category=E,
    severity=Severity.HIGH,
    confidence=0.45,
    description="Executors exited with code 137 (SIGKILL). Memory limits, the kernel OOM killer, preemption and manual kills "
    "all produce this code; without platform evidence the cause stays open.",
    requires={"executors"},
    hypothesis="executor-killed-sigkill",
    remediation="Collect the node's kernel log (dmesg) and the cluster manager's container status for these executors.",
    verification="The platform record names the killer; then apply the matching remediation.",
    contradiction="a platform record of OOMKilled or preemption replaces this with the specific cause",
    groups=("executor",),
)
def sigkill(ctx: RuleContext) -> Iterator[Finding]:
    lost = _lost(ctx, "sigkill")
    if not lost:
        return
    yield ctx.finding(
        f"executors {', '.join(v.id for v in lost[:6])}",
        f"{len(lost)} executor(s) exited with code 137 (SIGKILL); no record says who killed them.",
        evidence=_ev(ctx, lost),
    )


@rule(
    "EXEC004",
    "Executor exited with Spark's out-of-memory code (52)",
    category=Category.MEMORY,
    severity=Severity.CRITICAL,
    confidence=0.85,
    description="Executors exited with ExecutorExitCode 52, which Spark uses when an executor JVM throws OutOfMemoryError.",
    requires={"executors"},
    hypothesis="executor-heap-oom",
    remediation="See MEM001: lower memory per task or raise executor memory.",
    verification="No exit code 52 in the rerun.",
    groups=("executor", "memory"),
    priority=20,
)
def exit_52(ctx: RuleContext) -> Iterator[Finding]:
    lost = _lost(ctx, "spark-oom-exit")
    if lost:
        yield ctx.finding(
            f"executors {', '.join(v.id for v in lost[:6])}",
            f"{len(lost)} executor(s) exited with code 52 (JVM out of memory).",
            evidence=_ev(ctx, lost),
            confirming=True,
        )


@rule(
    "EXEC005",
    "Many executors lost",
    category=E,
    severity=Severity.HIGH,
    confidence=0.8,
    description="A large number or share of executors was lost unexpectedly during the application.",
    requires={"executors"},
    hypothesis="executor-repeated-loss",
    role=FindingRole.SYMPTOM,
    params={"min_lost": 3, "min_share": 0.2},
    remediation="A cluster-wide cause (memory sizing, preemption, node pool problems) is more likely than a single bad node.",
    verification="Count unexpected executor removals in the rerun.",
    groups=("executor",),
)
def repeated_loss(ctx: RuleContext) -> Iterator[Finding]:
    lost = ctx.executors.unexpected()
    workers = [v for v in ctx.executors.views.values() if not v.executor.is_driver]
    if (
        len(lost) >= int(ctx.param("min_lost"))
        and workers
        and len(lost) / len(workers) >= float(ctx.param("min_share"))
    ):
        yield ctx.finding(
            "executors",
            f"{len(lost)} of {len(workers)} executors were lost unexpectedly.",
            evidence=_ev(ctx, lost[:10]),
            attributes={"removal_kinds": dict(ctx.executors.removal_kinds)},
        )


@rule(
    "EXEC006",
    "Executor losses concentrated on one host",
    category=Category.INFRASTRUCTURE,
    severity=Severity.HIGH,
    confidence=0.65,
    description="Most unexpected executor losses happened on the same host, which points at the node rather than the workload.",
    requires={"executors"},
    hypothesis="host-level-failure",
    params={"min_losses": 2, "min_share": 0.7},
    remediation="Drain and inspect the node (disk, memory, kernel log); exclude it while investigating.",
    verification="Losses stop when the node is excluded.",
    contradiction="only one or two executors ran on other hosts, so concentration may reflect placement",
    groups=("executor", "infrastructure"),
)
def host_concentration(ctx: RuleContext) -> Iterator[Finding]:
    hl = ctx.executors.host_losses
    total = sum(hl.values())
    if (
        total < int(ctx.param("min_losses"))
        or len({v.executor.host for v in ctx.executors.views.values() if v.executor.host}) < 2
    ):
        return
    host, n = hl.most_common(1)[0]
    if n / total >= float(ctx.param("min_share")) and n >= int(ctx.param("min_losses")):
        views = [v for v in ctx.executors.unexpected() if v.executor.host == host]
        yield ctx.finding(
            f"host {host}",
            f"{n} of {total} unexpected executor losses were on host {host}.",
            evidence=_ev(ctx, views),
            components={"host": host},
        )


@rule(
    "EXEC007",
    "Executors were decommissioned (expected removal)",
    category=E,
    severity=Severity.INFO,
    confidence=0.85,
    description="Executors were removed by graceful decommissioning. These removals are planned and are not failures; "
    "they argue against treating their loss as a root cause.",
    requires={"executors"},
    role=FindingRole.CONTRADICTS,
    contradicts=("executor-loss", "executor-killed-sigkill", "executor-repeated-loss"),
    remediation="If shuffle data was lost after decommissioning, enable spark.storage.decommission.shuffleBlocks.enabled.",
    verification="",
    doc_refs=(DOC_DECOM,),
    groups=("executor",),
)
def decommissioned(ctx: RuleContext) -> Iterator[Finding]:
    views = _lost(ctx, "decommissioned")
    if views:
        yield ctx.finding(
            "executors", f"{len(views)} executor(s) were decommissioned on purpose.", evidence=_ev(ctx, views)
        )


@rule(
    "EXEC008",
    "Executors released by dynamic allocation (expected removal)",
    category=E,
    severity=Severity.INFO,
    confidence=0.8,
    description="With dynamic allocation enabled, executors 'killed by driver' were released as idle. Not a failure.",
    requires={"executors", "environment"},
    role=FindingRole.CONTRADICTS,
    contradicts=("executor-loss", "executor-repeated-loss"),
    remediation="If released executors held shuffle data that was needed later, enable the external shuffle service or "
    "spark.dynamicAllocation.shuffleTracking.enabled.",
    doc_refs=(DOC_DA,),
    groups=("executor",),
)
def dynamic_release(ctx: RuleContext) -> Iterator[Finding]:
    views = [v for v in _lost(ctx, "killed-by-driver") if v.removal and v.removal.expected]
    if views and ctx.executors.dynamic_allocation:
        yield ctx.finding(
            "executors", f"{len(views)} executor(s) were released by dynamic allocation.", evidence=_ev(ctx, views)
        )


@rule(
    "EXEC009",
    "Executors or nodes excluded after task failures",
    category=E,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="The scheduler excluded executors or nodes (spark.excludeOnFailure) after repeated task failures, shrinking capacity.",
    requires={"executors"},
    hypothesis="executor-exclusion",
    role=FindingRole.CONTRIBUTING,
    remediation="Investigate the failures that caused exclusion; exclusion protects the job but reduces parallelism.",
    verification="No exclusion events in the rerun.",
    groups=("executor",),
)
def exclusions(ctx: RuleContext) -> Iterator[Finding]:
    ex = [e for e in ctx.model.executors if any(not x.lifted for x in e.excluded)]
    nodes = [n for n in ctx.model.node_exclusions if not n.lifted]
    if not ex and not nodes:
        return
    ids = [ctx.ev(f"excluded:{e.executor_id}:0") for e in ex] + [
        ctx.ev(f"node-excluded:{i}") for i in range(len(nodes))
    ]
    yield ctx.finding(
        "scheduler", f"{len(ex)} executor(s) and {len(nodes)} node(s) were excluded after failures.", evidence=ids
    )


@rule(
    "EXEC010",
    "No executors could run the work",
    category=Category.INFRASTRUCTURE,
    severity=Severity.CRITICAL,
    confidence=0.75,
    description="Stages were submitted but no executor registered, or task sets were reported unschedulable, or the driver "
    "logged 'Initial job has not accepted any resources'.",
    requires={"events"},
    optional={"logs"},
    hypothesis="resource-allocation-failure",
    remediation="Check cluster capacity, queue limits, quotas and resource requests (cores, memory, GPUs) against what nodes offer.",
    verification="Executors register within seconds of submission in the rerun.",
    groups=("executor", "infrastructure"),
)
def no_executors(ctx: RuleContext) -> Iterator[Finding]:
    m = ctx.model
    pending = [s for s in m.stages if s.status in ("ACTIVE", "PENDING") and s.tasks_ended == 0]
    no_workers = not m.worker_executors and not m.is_local_mode and bool(m.stages)
    unsched = [i for i, u in enumerate(m.unschedulable) if not u.removed]
    recs = ctx.log_records("no-resources")
    if not ((no_workers and pending) or unsched or recs):
        return
    parts = []
    if no_workers and pending:
        parts.append(f"{len(pending)} stage(s) never ran a task and no executor registered")
    if unsched:
        parts.append(f"{len(unsched)} task set(s) were unschedulable")
    if recs:
        parts.append("the driver reported that the job had not accepted any resources")
    yield ctx.finding(
        "cluster",
        "; ".join(parts) + ".",
        evidence=[ctx.ev(f"unschedulable:{i}") for i in unsched]
        + [ctx.log_evidence(r) for r in recs[:3]]
        + [ctx.ev("app")],
        confirming=bool(recs or unsched),
    )


@rule(
    "EXEC011",
    "Slow executor allocation",
    category=Category.INFRASTRUCTURE,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Executors took a long time to register after being requested, or the first executor arrived long after the application started.",
    requires={"executors"},
    hypothesis="resource-allocation-failure",
    role=FindingRole.CONTRIBUTING,
    params={"max_delay_ms": 120_000},
    remediation="Check node autoscaling latency, image pull times and queue contention.",
    verification="Registration delays fall below the threshold.",
    groups=("executor", "performance"),
)
def allocation_delay(ctx: RuleContext) -> Iterator[Finding]:
    limit = float(ctx.param("max_delay_ms"))
    delays = [d for d in ctx.executors.allocation_delays_ms if d >= limit]
    first = ctx.executors.first_executor_ms
    start = ctx.model.app.start_ms
    startup = (first - start) if first is not None and start is not None else None
    if delays or (startup is not None and startup >= limit and not ctx.model.is_local_mode):
        yield ctx.finding(
            "executors",
            (f"{len(delays)} executor(s) took over {fmt_ms(limit)} from request to registration. " if delays else "")
            + (
                f"The first executor registered {fmt_ms(startup)} after the application started."
                if startup and startup >= limit
                else ""
            ),
            evidence=[ctx.ev("app")],
        )


EXEC012 = exception_rule(
    "EXEC012",
    "Python worker crashed",
    kinds=("python-worker-crash",),
    hypothesis="python-worker-crash",
    category=E,
    severity=Severity.HIGH,
    confidence=0.8,
    description="The Python worker process serving a task exited unexpectedly (native crash, memory kill, os._exit).",
    remediation="Enable spark.python.worker.faulthandler.enabled (3.5+) to capture the Python stack, check executor stderr, "
    "and check native extensions (numpy, pyarrow) for version mismatches.",
    verification="Rerun with faulthandler on; the crash should not recur after the fix.",
    groups=("executor", "python"),
)

EXEC013 = exception_rule(
    "EXEC013",
    "Executor disk full",
    kinds=("no-space-left",),
    hypothesis="executor-disk-full",
    category=Category.STORAGE,
    severity=Severity.HIGH,
    confidence=0.85,
    description="Writes to local disk (shuffle, spill, cache) failed with 'No space left on device'.",
    remediation="Give executors more local disk, point spark.local.dir to larger volumes, or reduce shuffle/spill volume.",
    verification="Disk usage on executors stays below capacity in the rerun.",
    groups=("executor", "storage"),
)


@rule(
    "EXEC014",
    "Executor JVM crashed",
    category=E,
    severity=Severity.HIGH,
    confidence=0.7,
    description="Executors exited with SIGABRT/SIGSEGV (134/139) or logged a JVM fatal error (hs_err).",
    requires={"executors"},
    optional={"logs"},
    hypothesis="executor-crash",
    remediation="Collect the hs_err_pid file from the executor's working directory; check native libraries and JVM version.",
    verification="No fatal JVM errors in the rerun.",
    groups=("executor",),
)
def jvm_crash(ctx: RuleContext) -> Iterator[Finding]:
    lost = _lost(ctx, "crashed")
    recs = ctx.log_records("hs-err")
    if lost or recs:
        yield ctx.finding(
            "executors",
            f"{len(lost)} executor(s) crashed; {len(recs)} fatal JVM error record(s) in logs.",
            evidence=_ev(ctx, lost) + [ctx.log_evidence(r) for r in recs[:3]],
            confirming=bool(recs),
        )


@rule(
    "EXEC015",
    "Executors terminated with SIGTERM from outside Spark",
    category=E,
    severity=Severity.MEDIUM,
    confidence=0.5,
    description="Executors exited with code 143 (SIGTERM) without a decommission record. Preemption, node scale-down or an "
    "operator usually sends this signal.",
    requires={"executors"},
    optional={"logs"},
    hypothesis="executor-terminated-sigterm",
    remediation="Find the sender in node or cluster-manager logs. Enable spark.decommission.enabled so SIGTERM triggers a graceful decommission.",
    verification="Platform records explain the terminations.",
    doc_refs=(DOC_DECOM,),
    groups=("executor", "infrastructure"),
)
def sigterm(ctx: RuleContext) -> Iterator[Finding]:
    lost = _lost(ctx, "sigterm")
    if lost and not _lost(ctx, "decommissioned"):
        yield ctx.finding("executors", f"{len(lost)} executor(s) exited with SIGTERM (143).", evidence=_ev(ctx, lost))


@rule(
    "EXEC016",
    "Lost executors spent much of their time in GC",
    category=Category.MEMORY,
    severity=Severity.MEDIUM,
    confidence=0.55,
    description="Executors that were lost had a much higher GC share of task time than the other executors.",
    requires={"executors", "tasks"},
    hypothesis="gc-pressure",
    role=FindingRole.CONTRIBUTING,
    params={"min_ratio": 0.2, "factor": 2.0},
    remediation="Reduce heap pressure on these executors (see MEM001) and check GC logs for long pauses.",
    verification="GC share on all executors stays below 10%.",
    groups=("executor", "gc"),
)
def lost_high_gc(ctx: RuleContext) -> Iterator[Finding]:
    lost = ctx.executors.unexpected()
    lost_ids = {v.id for v in lost}
    others = [
        v.gc_ratio
        for v in ctx.executors.views.values()
        if v.id not in lost_ids and not v.executor.is_driver and v.gc_ratio is not None
    ]
    med = sorted(others)[len(others) // 2] if others else 0.0
    hot = [
        v
        for v in lost
        if v.gc_ratio is not None
        and v.gc_ratio >= float(ctx.param("min_ratio"))
        and v.gc_ratio >= float(ctx.param("factor")) * med
    ]
    if hot:
        yield ctx.finding(
            "executors",
            f"{len(hot)} lost executor(s) spent {max(v.gc_ratio or 0 for v in hot):.0%} of task time in GC "
            f"(median of the other executors {med:.0%}).",
            evidence=_ev(ctx, hot),
        )
