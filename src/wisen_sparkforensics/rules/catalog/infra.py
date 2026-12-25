"""Infrastructure rules over platform evidence (INFRA001-INFRA014).

These rules only use records the platform wrote (Kubernetes events and pod status, YARN
diagnostics, cloud cluster events). They never infer a platform cause from Spark data alone.
"""

from __future__ import annotations

from collections.abc import Iterator

from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...sources.platform import PlatformEvent
from ..base import Rule, rule
from ..context import RuleContext

INFRA = Category.INFRASTRUCTURE


def _events(ctx: RuleContext, *kinds: str, codes: tuple[int, ...] = ()) -> list[PlatformEvent]:
    return [e for e in ctx.platform_events if e.kind in kinds or (codes and e.exit_code in codes)]


def _platform_finding(
    ctx: RuleContext,
    events: list[PlatformEvent],
    what: str,
    *,
    confirming: bool = True,
    role: FindingRole | None = None,
) -> Finding:
    execs = sorted({e.executor_id for e in events if e.executor_id})
    targets = sorted({e.target for e in events if e.target})
    return ctx.finding(
        f"executors {', '.join(execs[:6])}" if execs else (targets[0] if targets else "platform"),
        f"{what}: {len(events)} record(s)"
        + (f" for executor(s) {', '.join(execs[:8])}" if execs else "")
        + f"; e.g. {events[0].platform} {events[0].reason}: {events[0].message[:160]}",
        evidence=[ctx.platform_evidence(e) for e in events[:8]],
        confirming=confirming,
        components={"executor": execs[0] if len(execs) == 1 else None},
        attributes={"executors": execs, "targets": targets[:20], "platforms": sorted({e.platform for e in events})},
        role=role,
    )


def _simple(
    rid: str,
    name: str,
    hyp: str,
    kinds: tuple[str, ...],
    desc: str,
    remediation: str,
    *,
    sev: Severity = Severity.HIGH,
    conf: float = 0.85,
    codes: tuple[int, ...] = (),
    category: Category = INFRA,
    role: FindingRole | None = None,
    verification: str = "The platform reports no such events for the rerun.",
) -> Rule:
    @rule(
        rid,
        name,
        category=category,
        severity=sev,
        confidence=conf,
        description=desc,
        requires={"platform"},
        hypothesis=hyp,
        remediation=remediation,
        verification=verification,
        groups=("infrastructure",),
        priority=15,
        **({"role": role} if role else {}),
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        evs = _events(ctx, *kinds, codes=codes)
        if evs:
            yield _platform_finding(ctx, evs, name, role=role)

    return check


INFRA001 = _simple(
    "INFRA001",
    "Platform killed containers for exceeding memory",
    "container-memory-limit",
    ("oom-killed", "yarn-pmem", "yarn-vmem"),
    "Kubernetes reported OOMKilled, or YARN reported exit -103/-104 (memory limits), for executor containers.",
    "Raise spark.executor.memoryOverhead (and pyspark memory for Python) to cover observed process memory.",
    sev=Severity.CRITICAL,
    conf=0.95,
    codes=(-103, -104),
    category=Category.MEMORY,
)
INFRA002 = _simple(
    "INFRA002",
    "Pods evicted",
    "pod-eviction",
    ("evicted",),
    "The kubelet evicted executor pods (node memory, disk or PID pressure).",
    "Set requests equal to limits for executor pods (Guaranteed QoS), and fix node pressure (disk cleanup, larger nodes).",
)
INFRA003 = _simple(
    "INFRA003",
    "Nodes failed or became unreachable",
    "node-failure",
    ("node-not-ready", "node-lost", "node-shutdown", "yarn-aborted"),
    "The platform reported nodes as NotReady/lost/shut down (Kubernetes, YARN exit -100, Databricks NODES_LOST, EMR INSTANCE_FAILURE).",
    "Check node health and the cloud provider's instance events; use decommissioning with shuffle migration for planned removals.",
    codes=(-100,),
)
INFRA004 = _simple(
    "INFRA004",
    "Resource quota exhausted",
    "quota-exhausted",
    ("quota-exceeded",),
    "Pod creation failed because a namespace ResourceQuota or cloud quota was exhausted.",
    "Raise the quota or lower executor resource requests / spark.dynamicAllocation.maxExecutors.",
    sev=Severity.HIGH,
    conf=0.9,
)
INFRA005 = _simple(
    "INFRA005",
    "Node disk pressure",
    "executor-disk-full",
    ("disk-pressure", "yarn-disks-failed"),
    "Nodes reported disk pressure or failed disks, which can evict pods or fail shuffle writes.",
    "Increase node ephemeral storage or move spark.local.dir to dedicated volumes.",
    sev=Severity.MEDIUM,
    conf=0.7,
    codes=(-101,),
    category=Category.STORAGE,
    role=FindingRole.CONTRIBUTING,
)
INFRA007 = _simple(
    "INFRA007",
    "Executors preempted",
    "executor-preemption",
    ("preempted", "yarn-preempted"),
    "The platform preempted executors (Kubernetes preemption, YARN exit -102, spot/preemptible instance reclaim).",
    "Use non-preemptible capacity for critical stages, enable spark.decommission.enabled with shuffle block migration, "
    "or accept retries with enough spark.task.maxFailures.",
    conf=0.92,
    codes=(-102,),
)
INFRA008 = _simple(
    "INFRA008",
    "Container images could not be pulled",
    "image-pull-failure",
    ("image-pull-failed",),
    "Executor pods could not start because their image could not be pulled.",
    "Check the image name and tag, registry credentials (imagePullSecrets) and registry availability.",
)
INFRA009 = _simple(
    "INFRA009",
    "Executor pods could not be scheduled",
    "resource-allocation-failure",
    ("scheduling-failed", "create-failed", "scale-up-failed"),
    "The scheduler could not place executor pods (insufficient CPU/memory, node selectors, taints).",
    "Compare executor requests with node allocatable resources; check node selectors, tolerations and autoscaler limits.",
    conf=0.85,
)
INFRA010 = _simple(
    "INFRA010",
    "Containers killed by the application master or resource manager",
    "executor-terminated-sigterm",
    ("yarn-killed-by-am", "yarn-killed-by-rm", "killing"),
    "YARN (exit -105/-106) or Kubernetes ('Killing') terminated executor containers on request.",
    "Find out who requested the kill: dynamic allocation, the scheduler's excludeOnFailure.killExcludedExecutors, or an operator.",
    sev=Severity.MEDIUM,
    conf=0.6,
    codes=(-105, -106),
    category=Category.EXECUTOR,
)
INFRA011 = _simple(
    "INFRA011",
    "Platform storage or metastore unavailable",
    "storage-unavailable",
    ("storage-unavailable", "metastore-unavailable", "mount-failed"),
    "The platform reported its storage layer or metastore down (Databricks DBFS_DOWN/METASTORE_DOWN, failed volume mounts).",
    "Check the provider status page and retry once storage is back; this is not caused by the job.",
    category=Category.STORAGE,
)
INFRA013 = _simple(
    "INFRA013",
    "Autoscaler removed nodes during the run",
    "autoscaling-removal",
    ("scale-down",),
    "The cluster autoscaler scaled nodes down while the application was running.",
    "Protect executor pods from scale-down (cluster-autoscaler.kubernetes.io/safe-to-evict=false) or use decommissioning.",
    sev=Severity.MEDIUM,
    conf=0.6,
)


@rule(
    "INFRA006",
    "Containers were CPU-throttled",
    category=INFRA,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Platform metrics show CPU throttling for executor containers (CPU limit below what tasks use).",
    requires={"platform"},
    hypothesis="cpu-throttling",
    params={"min_ratio": 0.25},
    remediation="Raise CPU limits to match spark.executor.cores (or remove limits and keep requests), or lower cores per executor.",
    verification="Throttled periods drop below 5% in the rerun.",
    groups=("infrastructure", "performance"),
)
def cpu_throttling(ctx: RuleContext) -> Iterator[Finding]:
    evs = []
    for e in _events(ctx, "cpu-throttling"):
        ratio = e.attributes.get("throttled_ratio")
        if ratio is None or float(ratio) >= float(ctx.param("min_ratio")):
            evs.append(e)
    if evs:
        yield _platform_finding(ctx, evs, "CPU throttling")


@rule(
    "INFRA012",
    "Network interruption reported by the platform or across hosts",
    category=Category.NETWORK,
    severity=Severity.HIGH,
    confidence=0.65,
    description="The platform reported network problems, or connection failures hit several hosts within a short window.",
    requires={"platform"},
    optional={"exceptions"},
    hypothesis="network-interruption",
    remediation="Check the network path (security groups, CNI, DNS) for the time window; retry after recovery.",
    verification="No connection failures across hosts in the rerun.",
    groups=("infrastructure", "network"),
)
def network(ctx: RuleContext) -> Iterator[Finding]:
    evs = [e for e in ctx.platform_events if e.kind.startswith("network") or "network" in e.reason.lower()]
    if evs:
        yield _platform_finding(ctx, evs, "Network interruption")


@rule(
    "INFRA014",
    "Driver container terminated by the platform",
    category=Category.DRIVER,
    severity=Severity.CRITICAL,
    confidence=0.85,
    description="The platform reports the driver pod/container terminated (OOMKilled, error exit, eviction).",
    requires={"platform"},
    hypothesis="driver-terminated-abruptly",
    remediation="Size driver memory and overhead for collected results and plan size; check the driver container's exit reason.",
    verification="The driver container completes with exit code 0.",
    groups=("infrastructure", "driver"),
    priority=15,
)
def driver_container(ctx: RuleContext) -> Iterator[Finding]:
    evs = [
        e
        for e in ctx.platform_events
        if e.attributes.get("role") == "driver" and e.kind in ("oom-killed", "container-error", "evicted")
    ]
    if evs:
        f = _platform_finding(ctx, evs, "Driver container terminated")
        if any(e.kind == "oom-killed" for e in evs):
            f.hypothesis = "driver-oom"
        yield f
