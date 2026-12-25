"""Configuration rules (CFG001-CFG015), including drift against a baseline run.

A configuration change before a failure is reported as a candidate (contributing factor) with
its relevance to the incident's categories; it is never treated as proof.
"""

from __future__ import annotations

from collections.abc import Iterator

from ...drift.config import ConfigDrift, compare_configs, deprecated_in
from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import parse_duration_ms, parse_size
from ..base import Rule, rule
from ..context import RuleContext

F = Category.CONFIGURATION


def _drift(ctx: RuleContext) -> ConfigDrift | None:
    if ctx.inputs.baseline is None:
        return None
    cache = getattr(ctx, "_drift_cache", None)
    if cache is None:
        cache = compare_configs(ctx.inputs.baseline.settings, ctx.model.environment.spark_properties)
        ctx._drift_cache = cache  # type: ignore[attr-defined]
    return cache


def _drift_rule(rid: str, name: str, hyp: str, keys: tuple[str, ...], desc: str) -> Rule:
    @rule(
        rid,
        name,
        category=F,
        severity=Severity.MEDIUM,
        confidence=0.5,
        description=desc,
        requires={"baseline", "environment"},
        hypothesis=hyp,
        role=FindingRole.CONTRIBUTING,
        remediation="Review whether the change was intended; rerun with the baseline value to test whether it matters.",
        verification="A rerun with the baseline value behaves like the baseline.",
        confidence_note="0.5 by default, 0.65 when the setting is relevant to an observed failure category",
        groups=("configuration", "drift"),
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        d = _drift(ctx)
        if d is None:
            return
        ch = [c for c in d.changed if c.key in keys or any(c.key.startswith(k) for k in keys if k.endswith("."))]
        if ch:
            relevant = any(c.relevance == "high" for c in ch) and ctx.failure_observed
            yield ctx.finding(
                "configuration",
                "Changed since the baseline: " + "; ".join(f"{c.key}: {c.before} -> {c.after}" for c in ch[:6]) + ".",
                evidence=[ctx.ev("env")],
                confidence=0.65 if relevant else 0.5,
                attributes={"changes": [c.__dict__ for c in ch]},
            )

    return check


CFG011 = _drift_rule(
    "CFG011",
    "Cluster manager or deploy mode changed",
    "deploy-mode-changed",
    ("spark.master", "spark.submit.deployMode", "spark.kubernetes.container.image"),
    "The master URL, deploy mode or container image differs from the baseline run.",
)
CFG012 = _drift_rule(
    "CFG012",
    "Executor or driver resources changed",
    "resource-drift",
    (
        "spark.executor.memory",
        "spark.executor.memoryOverhead",
        "spark.executor.cores",
        "spark.executor.instances",
        "spark.driver.memory",
        "spark.driver.memoryOverhead",
        "spark.dynamicAllocation.maxExecutors",
        "spark.executor.pyspark.memory",
    ),
    "Memory, cores or executor counts differ from the baseline run.",
)
CFG013 = _drift_rule(
    "CFG013",
    "Shuffle partition count changed",
    "shuffle-partitions-changed",
    (
        "spark.sql.shuffle.partitions",
        "spark.default.parallelism",
        "spark.sql.adaptive.coalescePartitions.initialPartitionNum",
    ),
    "Shuffle parallelism differs from the baseline run.",
)
CFG014 = _drift_rule(
    "CFG014",
    "Serializer settings changed",
    "serializer-changed",
    ("spark.serializer", "spark.kryo.", "spark.kryoserializer."),
    "Serializer or Kryo settings differ from the baseline run.",
)


@rule(
    "CFG001",
    "Other relevant configuration changes since the baseline",
    category=F,
    severity=Severity.LOW,
    confidence=0.4,
    description="Settings relevant to the observed failure categories changed since the baseline (not covered by CFG011-CFG014).",
    requires={"baseline", "environment"},
    hypothesis="config-drift",
    role=FindingRole.CONTRIBUTING,
    remediation="Review the changes; test with the baseline values.",
    groups=("configuration", "drift"),
)
def other_drift(ctx: RuleContext) -> Iterator[Finding]:
    d = _drift(ctx)
    if d is None:
        return
    covered = (
        "spark.master",
        "spark.submit.deployMode",
        "spark.executor.",
        "spark.driver.memory",
        "spark.driver.memoryOverhead",
        "spark.sql.shuffle.partitions",
        "spark.default.parallelism",
        "spark.serializer",
        "spark.kryo",
        "spark.dynamicAllocation.maxExecutors",
        "spark.kubernetes.container.image",
        "spark.sql.adaptive.coalescePartitions.initialPartitionNum",
    )
    ch = [c for c in d.changed if not c.key.startswith(covered) and c.relevance != "low"]
    if ch:
        yield ctx.finding(
            "configuration",
            f"{len(ch)} other relevant setting(s) changed: "
            + "; ".join(f"{c.key}: {c.before} -> {c.after}" for c in ch[:6])
            + ".",
            evidence=[ctx.ev("env")],
            attributes={"changes": [c.__dict__ for c in ch[:30]]},
        )


@rule(
    "CFG010",
    "Settings present in the baseline are missing",
    category=F,
    severity=Severity.LOW,
    confidence=0.45,
    description="Settings explicitly set in the baseline run are absent now, so their Spark defaults apply.",
    requires={"baseline", "environment"},
    hypothesis="missing-config",
    role=FindingRole.CONTRIBUTING,
    remediation="Restore the missing settings if they were intentional.",
    groups=("configuration", "drift"),
)
def missing(ctx: RuleContext) -> Iterator[Finding]:
    d = _drift(ctx)
    if d is not None and d.removed:
        yield ctx.finding(
            "configuration",
            "Missing since the baseline: " + ", ".join(f"{k}={v}" for k, v in list(d.removed.items())[:8]) + ".",
            evidence=[ctx.ev("env")],
            attributes={"removed": d.removed},
        )


@rule(
    "CFG002",
    "Deprecated configuration in use",
    category=F,
    severity=Severity.LOW,
    confidence=0.9,
    description="The application sets configuration keys that are deprecated or removed in its Spark version.",
    requires={"environment"},
    hypothesis="deprecated-config",
    role=FindingRole.OBSERVATION,
    remediation="Replace each deprecated key with its successor (see the attributes).",
    groups=("configuration",),
)
def deprecated(ctx: RuleContext) -> Iterator[Finding]:
    hits = deprecated_in(ctx.model.environment.spark_properties, ctx.model.app.spark_version)
    if hits:
        yield ctx.finding(
            "configuration",
            f"{len(hits)} deprecated setting(s): "
            + "; ".join(f"{h['key']} -> {h['replacement']}" for h in hits[:6])
            + ".",
            evidence=[ctx.ev("env")],
            attributes={"deprecated": hits},
        )


@rule(
    "CFG003",
    "Conflicting configuration",
    category=F,
    severity=Severity.MEDIUM,
    confidence=0.75,
    description="Settings that contradict each other (skew join on while AQE off; off-heap size without off-heap enabled; "
    "speculation with maxFailures 1).",
    requires={"environment"},
    hypothesis="conflicting-config",
    role=FindingRole.CONTRIBUTING,
    remediation="Make the settings consistent (see the listed pairs).",
    groups=("configuration",),
)
def conflicting(ctx: RuleContext) -> Iterator[Finding]:
    pairs = []
    if (ctx.conf("spark.sql.adaptive.enabled") or "").lower() == "false" and (
        ctx.conf("spark.sql.adaptive.skewJoin.enabled") or ""
    ).lower() == "true":
        pairs.append("spark.sql.adaptive.skewJoin.enabled=true has no effect with spark.sql.adaptive.enabled=false")
    if (
        ctx.conf("spark.memory.offHeap.size")
        and (ctx.conf("spark.memory.offHeap.enabled") or "false").lower() != "true"
    ):
        pairs.append("spark.memory.offHeap.size is set but spark.memory.offHeap.enabled is false")
    if (ctx.conf("spark.dynamicAllocation.enabled") or "").lower() == "true" and ctx.conf("spark.executor.instances"):
        pairs.append("spark.executor.instances is set with dynamic allocation (it becomes the initial count only)")
    if pairs:
        yield ctx.finding(
            "configuration", "; ".join(pairs) + ".", evidence=[ctx.ev("env")], attributes={"conflicts": pairs}
        )


@rule(
    "CFG004",
    "Heartbeat interval not below the network timeout",
    category=F,
    severity=Severity.HIGH,
    confidence=0.9,
    description="spark.executor.heartbeatInterval must be much smaller than spark.network.timeout; otherwise executors are "
    "declared dead between heartbeats.",
    requires={"environment"},
    hypothesis="invalid-timeout-config",
    role=FindingRole.CONTRIBUTING,
    remediation="Keep heartbeatInterval (default 10s) well below spark.network.timeout (default 120s).",
    groups=("configuration", "network"),
)
def timeouts(ctx: RuleContext) -> Iterator[Finding]:
    hb = parse_duration_ms(ctx.conf("spark.executor.heartbeatInterval", "10s"), "ms")
    nt = parse_duration_ms(ctx.conf("spark.network.timeout", "120s"), "s")
    if hb and nt and hb >= nt:
        yield ctx.finding(
            "configuration",
            f"spark.executor.heartbeatInterval ({ctx.conf('spark.executor.heartbeatInterval')}) is not below "
            f"spark.network.timeout ({ctx.conf('spark.network.timeout') or '120s'}).",
            evidence=[ctx.ev("env")],
        )


@rule(
    "CFG005",
    "Driver result size unlimited",
    category=F,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="spark.driver.maxResultSize=0 removes the guard against collecting too much, and the driver failed.",
    requires={"environment"},
    hypothesis="unlimited-result-size",
    role=FindingRole.CONTRIBUTING,
    remediation="Set a finite spark.driver.maxResultSize (e.g. 1g-4g) so oversized collects fail fast with a clear error.",
    groups=("configuration", "driver"),
)
def unlimited(ctx: RuleContext) -> Iterator[Finding]:
    if ctx.memory.config.max_result_size == 0 and (
        ctx.exceptions.with_kind("jvm-heap-oom", "gc-overhead", "py4j-gateway") or not ctx.model.app.ended
    ):
        yield ctx.finding(
            "configuration",
            "spark.driver.maxResultSize=0 (unlimited) while the driver failed or stopped abruptly.",
            evidence=[ctx.ev("env")],
        )


@rule(
    "CFG006",
    "Task retries disabled",
    category=F,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="spark.task.maxFailures=1 turns any transient task failure (lost executor, fetch failure, timeout) into a job failure.",
    requires={"environment", "tasks"},
    hypothesis="no-task-retries",
    role=FindingRole.CONTRIBUTING,
    remediation="Use the default spark.task.maxFailures=4 unless tests need fail-fast behaviour.",
    groups=("configuration",),
)
def no_retries(ctx: RuleContext) -> Iterator[Finding]:
    if ctx.conf("spark.task.maxFailures") == "1" and ctx.model.failed_jobs:
        transient = any(t.reason in ("ExecutorLostFailure", "FetchFailed") for t in ctx.model.task_failures)
        yield ctx.finding(
            "configuration",
            "spark.task.maxFailures=1: the first task failure failed the job"
            + (" (a transient failure kind was observed)." if transient else "."),
            evidence=[ctx.ev("env")],
            confidence=0.8 if transient else 0.5,
        )


@rule(
    "CFG007",
    "Memory overhead set low",
    category=F,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="spark.executor.memoryOverhead is set explicitly below the usual minimum (max(384 MiB, 10% of heap)) and "
    "containers were killed for memory.",
    requires={"environment"},
    hypothesis="low-memory-overhead",
    role=FindingRole.CONTRIBUTING,
    remediation="Remove the explicit overhead or raise it to at least 10-20% of executor memory (more for PySpark).",
    groups=("configuration", "memory"),
)
def low_overhead(ctx: RuleContext) -> Iterator[Finding]:
    cfg = ctx.memory.config
    if not cfg.overhead_explicit or cfg.executor_heap is None or cfg.executor_overhead is None:
        return
    floor = max(384 * 1024**2, 0.10 * cfg.executor_heap)
    killed = bool(ctx.exceptions.with_kind("container-memory-kill")) or any(
        e.kind == "oom-killed" for e in ctx.platform_events
    )
    if cfg.executor_overhead < floor and killed:
        yield ctx.finding(
            "configuration",
            f"spark.executor.memoryOverhead={ctx.conf('spark.executor.memoryOverhead')} is below "
            f"{floor / 1024**2:.0f} MiB while containers were killed for memory.",
            evidence=[ctx.ev("env")],
        )


@rule(
    "CFG008",
    "Adaptive query execution disabled",
    category=F,
    severity=Severity.LOW,
    confidence=0.6,
    description="AQE (default on since Spark 3.2) is explicitly off while skew or partition-size problems were found.",
    requires={"environment", "tasks"},
    hypothesis="aqe-disabled",
    role=FindingRole.CONTRIBUTING,
    remediation="Enable spark.sql.adaptive.enabled so Spark can coalesce partitions and split skewed ones at runtime.",
    groups=("configuration", "skew"),
)
def aqe_disabled(ctx: RuleContext) -> Iterator[Finding]:
    if (ctx.conf("spark.sql.adaptive.enabled") or "").lower() == "false" and ctx.skew.skewed():
        yield ctx.finding(
            "configuration",
            "spark.sql.adaptive.enabled=false while skewed stages were found.",
            evidence=[ctx.ev("env")],
        )


@rule(
    "CFG009",
    "Off-heap memory enabled without a size",
    category=F,
    severity=Severity.HIGH,
    confidence=0.9,
    description="spark.memory.offHeap.enabled=true requires spark.memory.offHeap.size > 0.",
    requires={"environment"},
    hypothesis="offheap-misconfigured",
    remediation="Set spark.memory.offHeap.size, and add it to the container size accounting.",
    groups=("configuration", "memory"),
)
def offheap(ctx: RuleContext) -> Iterator[Finding]:
    if (ctx.conf("spark.memory.offHeap.enabled") or "false").lower() == "true" and not (
        parse_size(ctx.conf("spark.memory.offHeap.size"), "") or 0
    ):
        yield ctx.finding(
            "configuration",
            "Off-heap memory is enabled with no positive spark.memory.offHeap.size.",
            evidence=[ctx.ev("env")],
        )


@rule(
    "CFG015",
    "ANSI mode turned bad values into errors",
    category=F,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="ANSI SQL mode is on (the default from Spark 4.0) and the failure is an ANSI error (division by zero, invalid "
    "cast, overflow). The same data returned NULL under non-ANSI semantics, which matters after an upgrade.",
    requires={"exceptions"},
    hypothesis="ansi-mode-errors",
    role=FindingRole.CONTRIBUTING,
    remediation="Fix the data or use try_* functions. Setting spark.sql.ansi.enabled=false restores old behaviour but hides bad data.",
    groups=("configuration", "dataquality"),
)
def ansi(ctx: RuleContext) -> Iterator[Finding]:
    ansi_on = (ctx.conf("spark.sql.ansi.enabled") or "").lower() == "true" or (
        ctx.conf("spark.sql.ansi.enabled") is None and (ctx.model.app.spark_version or "").startswith("4")
    )
    groups = ctx.exceptions.with_kind("divide-by-zero", "cast-invalid-input", "arithmetic-overflow")
    if ansi_on and groups:
        yield ctx.finding(
            "configuration",
            f"ANSI mode is on (Spark {ctx.model.app.spark_version or '?'}) and {groups[0].root_class} "
            f"[{groups[0].representative.root_cause.error_class or '-'}] was raised.",
            evidence=[*ctx.group_evidence(groups[0], 3), ctx.ev("env")],
        )
