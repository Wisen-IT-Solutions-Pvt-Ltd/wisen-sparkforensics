"""Dependency and environment rules (DEP001-DEP012). Diagnosis only: nothing is installed or changed."""

from __future__ import annotations

from collections.abc import Iterator

from ...analyzers.dependencies import diff_environments, java_major, spark_minor, support_for
from ...models.common import Category, FindingRole, Severity, SourceType
from ...models.findings import Finding
from ..base import Rule, rule
from ..context import RuleContext
from ..helpers import exception_rule

P = Category.DEPENDENCY
_VERIFY = "The job starts and runs the failing stage without class or import errors."


def _dep(
    rid: str,
    name: str,
    kinds: tuple[str, ...],
    hyp: str,
    desc: str,
    remediation: str,
    *,
    conf: float = 0.85,
    sev: Severity = Severity.HIGH,
) -> Rule:
    return exception_rule(
        rid,
        name,
        kinds=kinds,
        hypothesis=hyp,
        category=P,
        severity=sev,
        confidence=conf,
        description=desc,
        remediation=remediation,
        verification=_VERIFY,
        remediation_kind="dependency",
        groups=("dependency",),
        prevention="Build one pinned environment (container image or packed venv) for driver and executors.",
    )


DEP001 = _dep(
    "DEP001",
    "JVM class missing",
    ("class-not-found",),
    "missing-jvm-class",
    "A class could not be found on the driver or executor classpath.",
    "Add the jar with --jars or spark.jars.packages; make sure executors receive it (not only the driver).",
)
DEP002 = _dep(
    "DEP002",
    "Binary incompatibility between libraries",
    ("no-such-method",),
    "binary-incompatibility",
    "NoSuchMethodError/AbstractMethodError/IncompatibleClassChangeError: code compiled against one library version ran "
    "against another.",
    "Find the duplicated library (DEP005), align versions, or shade it in the application jar.",
)
DEP003 = _dep(
    "DEP003",
    "Python module missing",
    ("python-module-missing",),
    "missing-python-module",
    "A Python import failed on executors or the driver.",
    "Ship the package (spark.archives with a packed venv/conda env, --py-files) or bake it into the image.",
)
DEP006 = _dep(
    "DEP006",
    "Driver and workers use different Python versions",
    ("python-version-mismatch",),
    "python-version-mismatch",
    "PySpark refused to run because the worker's Python minor version differs from the driver's.",
    "Point PYSPARK_PYTHON and PYSPARK_DRIVER_PYTHON at interpreters of the same version.",
    conf=0.95,
)
DEP010 = _dep(
    "DEP010",
    "Native library failed to load",
    ("native-library",),
    "native-library",
    "A native library (.so/.dll) was missing or built for another platform.",
    "Install the native dependency in the image or use a pure-Java/pure-Python alternative.",
    conf=0.75,
    sev=Severity.MEDIUM,
)


@rule(
    "DEP004",
    "Jar built for another Scala version",
    category=P,
    severity=Severity.HIGH,
    confidence=0.75,
    description="Classpath jars carry a Scala suffix (_2.12 / _2.13) different from Spark's Scala version.",
    requires={"environment"},
    hypothesis="scala-binary-mismatch",
    remediation="Use the artifact built for Spark's Scala version (Spark 4 is Scala 2.13 only).",
    verification="All _2.1x jars match Spark's Scala binary version.",
    groups=("dependency",),
)
def scala_mismatch(ctx: RuleContext) -> Iterator[Finding]:
    jars = ctx.dependencies.scala_mismatched_jars
    if jars:
        yield ctx.finding(
            "classpath",
            f"{len(jars)} jar(s) built for another Scala version than Spark's {ctx.dependencies.scala_version}: "
            f"{', '.join(jars[:5])}.",
            evidence=[ctx.ev("env")],
            attributes={"jars": jars[:50]},
        )


@rule(
    "DEP005",
    "Several versions of the same library on the classpath",
    category=P,
    severity=Severity.MEDIUM,
    confidence=0.5,
    description="The classpath contains more than one version of the same artifact; which one loads depends on order.",
    requires={"environment"},
    hypothesis="jar-conflict",
    role=FindingRole.CONTRIBUTING,
    remediation="Remove duplicates or shade the library; check spark.jars, --packages and the cluster's default jars.",
    confidence_note="0.5; 0.75 when a binary-incompatibility error was also observed",
    groups=("dependency",),
)
def jar_conflicts(ctx: RuleContext) -> Iterator[Finding]:
    c = ctx.dependencies.jar_conflicts
    if c:
        linked = bool(ctx.exceptions.with_kind("no-such-method", "class-not-found", "invalid-class"))
        yield ctx.finding(
            "classpath",
            f"{len(c)} artifact(s) present in several versions: "
            + "; ".join(f"{x.artifact} {', '.join(x.versions)}" for x in c[:4])
            + ".",
            evidence=[ctx.ev("env")],
            confidence=0.75 if linked else 0.5,
            role=FindingRole.CAUSE if linked else None,
            attributes={"conflicts": [x.__dict__ for x in c[:30]]},
        )


@rule(
    "DEP007",
    "PySpark version differs from the cluster's Spark",
    category=P,
    severity=Severity.HIGH,
    confidence=0.8,
    description="The pyspark package in the Python environment has a different minor version than the Spark runtime.",
    requires={"env-snapshot", "events"},
    hypothesis="pyspark-version-mismatch",
    remediation="Install pyspark matching the cluster (pyspark==<spark version>), or use the cluster's bundled PySpark.",
    verification="pyspark.__version__ equals the Spark version reported in the event log.",
    groups=("dependency",),
)
def pyspark_mismatch(ctx: RuleContext) -> Iterator[Finding]:
    sv = spark_minor(ctx.model.app.spark_version)
    for role, snap in ctx.inputs.env_snapshots.items():
        pv = spark_minor((snap.get("packages") or {}).get("pyspark"))
        if sv and pv and sv != pv:
            eid = ctx.store.record(
                SourceType.ENVIRONMENT_SNAPSHOT,
                role,
                "environment-snapshot",
                f"{role} environment has pyspark {(snap.get('packages') or {}).get('pyspark')}.",
                key=f"env:{role}:{snap.get('fingerprint')}",
                attributes={"python": snap.get("python")},
            )
            yield ctx.finding(
                role,
                f"pyspark {snap['packages']['pyspark']} in the {role} environment, Spark runtime {ctx.model.app.spark_version}.",
                evidence=[eid, ctx.ev("app")],
            )
            return


@rule(
    "DEP008",
    "pandas or PyArrow version unsupported",
    category=P,
    severity=Severity.MEDIUM,
    confidence=0.75,
    description="Installed pandas/PyArrow are below the minimum this Spark version supports, or PySpark reported so.",
    requires={"events"},
    optional={"exceptions", "env-snapshot"},
    hypothesis="arrow-pandas-version",
    remediation="Install the minimum supported versions (see the PySpark installation page for your Spark version).",
    verification="import pyspark.pandas / Arrow conversions work.",
    groups=("dependency",),
)
def arrow_version(ctx: RuleContext) -> Iterator[Finding]:
    groups = ctx.exceptions.with_kind("arrow-version")
    if groups:
        yield ctx.finding(
            "python environment",
            f"PySpark reported an unsupported pandas/PyArrow version: {groups[0].message[:160]}",
            evidence=ctx.group_evidence(groups[0]),
            confirming=True,
        )
        return
    sup = support_for(ctx.model.app.spark_version)
    if not sup:
        return
    for role, snap in ctx.inputs.env_snapshots.items():
        pk = snap.get("packages") or {}
        for name, minimum in (("pandas", sup["pandas_min"]), ("pyarrow", sup["pyarrow_min"])):
            have = pk.get(name)
            if have and _vtuple(have) < _vtuple(minimum):
                yield ctx.finding(
                    role,
                    f"{name} {have} in the {role} environment is below the minimum {minimum} for Spark {ctx.model.app.spark_version}.",
                    evidence=[ctx.ev("app")],
                )
                return


def _vtuple(v: str) -> tuple[int, ...]:
    out = []
    for part in v.split(".")[:3]:
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)


@rule(
    "DEP009",
    "Java version not supported by this Spark version",
    category=P,
    severity=Severity.HIGH,
    confidence=0.8,
    description="The JVM version recorded in the environment is outside the versions this Spark release supports.",
    requires={"environment", "events"},
    hypothesis="java-version-unsupported",
    remediation="Run Spark 3.4/3.5 on Java 8, 11 or 17, and Spark 4.x on Java 17 or 21.",
    verification="Environment shows a supported Java version.",
    doc_refs=("https://spark.apache.org/docs/latest/#downloading",),
    groups=("dependency",),
)
def java_unsupported(ctx: RuleContext) -> Iterator[Finding]:
    if ctx.dependencies.java_supported is False:
        sup = support_for(ctx.model.app.spark_version) or {}
        yield ctx.finding(
            "JVM",
            f"Java {java_major(ctx.dependencies.java_version)} with Spark {ctx.model.app.spark_version} "
            f"(supported: {sorted(sup.get('java', []))}).",
            evidence=[ctx.ev("env")],
        )


@rule(
    "DEP011",
    "Driver and executor environments differ",
    category=P,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="Environment snapshots from the driver and executors differ in Python version or package versions.",
    requires={"env-snapshot"},
    hypothesis="driver-executor-env-diff",
    remediation="Use one environment artifact for both (spark.archives with a packed environment, or one container image).",
    verification="Driver and executor snapshots have the same fingerprint.",
    groups=("dependency",),
)
def driver_vs_executor(ctx: RuleContext) -> Iterator[Finding]:
    snaps = ctx.inputs.env_snapshots
    drv = snaps.get("driver") or snaps.get("current")
    if drv is None:
        return
    for role, snap in snaps.items():
        if not role.startswith("executor"):
            continue
        d = diff_environments(drv, snap)
        if not d.empty:
            eid = ctx.store.record(
                SourceType.ENVIRONMENT_SNAPSHOT,
                role,
                "environment-diff",
                f"Driver vs {role}: {len(d.changed)} changed, "
                f"{len(d.added)} added, {len(d.removed)} missing package(s).",
                key=f"envdiff:{role}",
                attributes=d.to_dict(),
            )
            yield ctx.finding(
                role,
                f"Driver and {role} environments differ: python {d.python_changed or 'same'}, {len(d.changed)} package "
                f"version(s) differ, {len(d.removed)} missing on executors.",
                evidence=[eid],
            )
            return


@rule(
    "DEP012",
    "Dependencies changed since the baseline",
    category=P,
    severity=Severity.MEDIUM,
    confidence=0.5,
    description="The Python environment or classpath differs from the last good run. A change before a failure is a "
    "candidate, not a proven cause.",
    requires={"env-snapshot"},
    optional={"baseline"},
    hypothesis="dependency-drift",
    role=FindingRole.CONTRIBUTING,
    remediation="Review the changed packages against the failing code path; pin versions.",
    verification="Rerun with the baseline versions to see whether the failure disappears.",
    groups=("dependency", "drift"),
)
def drift(ctx: RuleContext) -> Iterator[Finding]:
    snaps = ctx.inputs.env_snapshots
    base, cur = snaps.get("baseline"), snaps.get("current") or snaps.get("driver")
    jars_now = set(ctx.model.environment.classpath_jars)
    jars_then = set(ctx.inputs.baseline.jars) if ctx.inputs.baseline else set()
    changes = []
    attrs: dict[str, object] = {}
    if base and cur:
        d = diff_environments(base, cur)
        if not d.empty:
            changes.append(
                f"{len(d.changed)} package version change(s), {len(d.added)} added, {len(d.removed)} removed"
            )
            attrs["python"] = d.to_dict()
    if jars_then and jars_now and jars_then != jars_now:
        changes.append(f"{len(jars_now - jars_then)} jar(s) added, {len(jars_then - jars_now)} removed")
        attrs["jars_added"] = sorted(jars_now - jars_then)[:30]
    if changes:
        linked = ctx.failure_observed and bool(
            ctx.exceptions.with_kind("class-not-found", "no-such-method", "python-module-missing", "invalid-class")
        )
        yield ctx.finding(
            "environment",
            "Since the baseline: " + "; ".join(changes) + ".",
            evidence=[ctx.ev("env") or ctx.ev("app")],
            confidence=0.7 if linked else 0.5,
            attributes=attrs,
        )
