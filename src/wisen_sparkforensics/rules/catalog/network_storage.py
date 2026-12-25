"""Network (NET001-NET006), storage (STO001-STO007) and permission (PERM001-PERM005) rules."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...exception_intelligence.analyzer import ExceptionGroup
from ...models.common import Category, Severity
from ...models.findings import Finding
from ..base import Rule, rule
from ..context import RuleContext
from ..helpers import exception_rule

N, S, P = Category.NETWORK, Category.STORAGE, Category.PERMISSION


def _transient(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any] | None:
    """Transient-looking errors that never failed a job are weaker evidence."""
    if not ctx.model.failed_jobs and not ctx.model.failed_stages and not any(q.exception for q in ctx.model.streaming):
        spec["confidence"] *= 0.7
        spec["summary"] += " (no job failed; retries may have absorbed these)"
    return spec


def _x(
    rid: str,
    name: str,
    kinds: tuple[str, ...],
    hyp: str,
    cat: Category,
    desc: str,
    remediation: str,
    *,
    conf: float = 0.75,
    sev: Severity = Severity.HIGH,
    refine: Any = None,
    kind: str = "infrastructure",
) -> Rule:
    return exception_rule(
        rid,
        name,
        kinds=kinds,
        hypothesis=hyp,
        category=cat,
        severity=sev,
        confidence=conf,
        description=desc,
        remediation=remediation,
        refine=refine,
        remediation_kind=kind,
        verification="The error does not recur in the rerun.",
        groups=(cat.value,),
    )


NET001 = _x(
    "NET001",
    "RPC timeouts",
    ("rpc-timeout",),
    "rpc-timeout",
    N,
    "Driver/executor RPCs did not answer within spark.rpc.askTimeout / spark.network.timeout.",
    "Look for long GC pauses or an overloaded driver first; then network health. Raise timeouts last.",
    sev=Severity.MEDIUM,
    refine=_transient,
)
NET002 = _x(
    "NET002",
    "Connections refused or reset",
    ("connection-refused",),
    "connection-failure",
    N,
    "Connections between Spark processes or to external services were refused or reset.",
    "Check whether the peer process was alive at that time (executor loss) and firewall/security rules.",
    sev=Severity.MEDIUM,
    conf=0.65,
    refine=_transient,
)
NET003 = _x(
    "NET003",
    "Host names could not be resolved",
    ("unknown-host",),
    "dns-failure",
    N,
    "DNS resolution failed for a host used by the job.",
    "Check DNS configuration on driver and executors and the host names in configuration (endpoints, metastore).",
    conf=0.85,
)
NET006 = _x(
    "NET006",
    "TLS handshake failed",
    ("ssl-handshake",),
    "tls-failure",
    N,
    "A TLS connection failed certificate validation or the handshake.",
    "Add the CA to the truststore used by the JVM/Python, or renew expired certificates.",
    conf=0.85,
)


@rule(
    "NET004",
    "Block transfers failed",
    category=N,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Logs show failures fetching blocks (broadcast, cached or shuffle blocks) outside of task FetchFailed reasons.",
    requires={"logs"},
    hypothesis="block-transfer-failure",
    remediation="Check network stability and whether the serving executor was alive; consider spark.shuffle.io.maxRetries.",
    verification="No block fetch errors in executor logs.",
    groups=("network",),
)
def block_transfer(ctx: RuleContext) -> Iterator[Finding]:
    recs = [r for r in ctx.log_records("fetch-failure") if r.level in ("WARN", "ERROR")]
    if len(recs) >= 2:
        yield ctx.finding(
            "network",
            f"{len(recs)} block fetch error record(s) in logs.",
            evidence=[ctx.log_evidence(r) for r in recs[:5]],
        )


@rule(
    "NET005",
    "Network timeouts across many hosts at once",
    category=N,
    severity=Severity.HIGH,
    confidence=0.6,
    description="Timeouts or connection failures hit several hosts within a short window, which points at the network "
    "rather than one machine.",
    requires={"exceptions"},
    hypothesis="network-wide-timeouts",
    params={"min_hosts": 3, "window_ms": 300_000},
    remediation="Check the network for that window (switch, CNI, cloud network incidents).",
    groups=("network",),
)
def wide_timeouts(ctx: RuleContext) -> Iterator[Finding]:
    groups = ctx.exceptions.with_kind("socket-timeout", "rpc-timeout", "connection-refused")
    occ = [
        (o.time_ms, o.host or o.executor_id)
        for g in groups
        for o in g.occurrences
        if o.time_ms and (o.host or o.executor_id)
    ]
    occ.sort()
    win = float(ctx.param("window_ms"))
    for i, (t0, _) in enumerate(occ):
        hosts = {h for t, h in occ[i:] if t - t0 <= win}
        if len(hosts) >= int(ctx.param("min_hosts")):
            yield ctx.finding(
                "network",
                f"Timeouts/connection failures on {len(hosts)} hosts or executors within {win / 1000:.0f} s.",
                evidence=[e for g in groups[:3] for e in ctx.group_evidence(g, 3)],
                time_ms=t0,
            )
            return


STO001 = _x(
    "STO001",
    "Output commit failed",
    ("output-commit",),
    "output-commit-failure",
    S,
    "The output committer could not commit task or job output (rename failures, denied commits).",
    "Use an object-store-aware committer (S3A magic/staging committers, manifest committer on ABFS/GCS) and avoid "
    "concurrent writers to one path.",
)
STO002 = _x(
    "STO002",
    "Object store throttled requests",
    ("object-store-throttling",),
    "object-store-throttling",
    S,
    "The object store answered with throttling errors (503 SlowDown, 429).",
    "Reduce request rate: fewer, larger files; enable retries with backoff (fs.s3a.retry.*); spread prefixes.",
    sev=Severity.MEDIUM,
    refine=_transient,
)
STO003 = _x(
    "STO003",
    "Input path missing or changed during the run",
    ("file-not-found",),
    "input-path-missing",
    S,
    "A path the job reads did not exist, or files were replaced while the job ran.",
    "Check the upstream delivery; REFRESH TABLE after files change; avoid overwriting tables that are being read.",
    conf=0.85,
)
STO004 = _x(
    "STO004",
    "HDFS blocks unavailable",
    ("hdfs-block-missing",),
    "hdfs-block-missing",
    S,
    "HDFS could not serve a block (DataNodes down, under-replication).",
    "Check HDFS health (hdfs fsck) and DataNodes.",
)
STO005 = _x(
    "STO005",
    "Local directories unusable",
    ("local-dir-failure",),
    "local-dir-failure",
    S,
    "Spark could not create its local block-manager directories.",
    "Check spark.local.dir paths exist, are writable and have space.",
)
STO006 = _x(
    "STO006",
    "Concurrent Delta Lake writers conflicted",
    ("delta-concurrent",),
    "delta-concurrent-write",
    S,
    "A Delta transaction conflicted with a concurrent commit.",
    "Partition concurrent writers apart, or retry the transaction; check isolation level.",
    sev=Severity.MEDIUM,
    kind="code",
)
STO007 = _x(
    "STO007",
    "Iceberg commit conflict",
    ("iceberg-commit",),
    "iceberg-commit-conflict",
    S,
    "An Iceberg commit failed against concurrent changes.",
    "Tune commit.retry.num-retries / wait, or serialize writers to the table.",
    sev=Severity.MEDIUM,
    kind="code",
)

PERM001 = _x(
    "PERM001",
    "Permission denied",
    ("permission-denied",),
    "permission-denied",
    P,
    "The identity running the job lacked permission on a file, directory or resource.",
    "Grant the job's identity the needed access to the path in the error (read/write/execute).",
    conf=0.9,
    kind="infrastructure",
)
PERM002 = _x(
    "PERM002",
    "Cloud storage access denied",
    ("cloud-forbidden",),
    "cloud-access-denied",
    P,
    "The cloud storage service returned 403/AccessDenied.",
    "Check the IAM role / service principal / service account policy for the bucket or container and prefix.",
    conf=0.85,
)
PERM003 = _x(
    "PERM003",
    "Credentials or tokens expired",
    ("token-expired",),
    "credential-expiry",
    P,
    "A delegation token, Kerberos ticket or session token expired during the run.",
    "Configure renewal (spark.kerberos.keytab and principal) or shorter-lived jobs; check clock skew for Kerberos.",
    conf=0.8,
)
PERM004 = _x(
    "PERM004",
    "Missing catalog privileges",
    ("catalog-privilege",),
    "catalog-privilege",
    P,
    "The catalog's access control denied a table operation.",
    "Grant the privilege on the table/schema to the job's principal.",
    conf=0.9,
)
PERM005 = _x(
    "PERM005",
    "No cloud credentials available",
    ("credentials-missing",),
    "credentials-missing",
    P,
    "No credential provider could supply credentials on the driver or executors.",
    "Attach the instance role / workload identity to the nodes, or configure the credential provider chain.",
    conf=0.85,
)
