"""Serialization rules (SER001-SER010). Nothing is ever deserialized to diagnose these."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...analyzers.serialization import serialization_context
from ...exception_intelligence.analyzer import ExceptionGroup
from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ..base import Rule, rule
from ..context import RuleContext
from ..helpers import exception_rule

Z = Category.SERIALIZATION


def _context(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any]:
    text = "\n".join(e.message for g in groups[:3] for e in g.representative.all_exceptions())
    sc = serialization_context(text)
    spec["attributes"]["serialization"] = sc.to_dict()
    what = sc.problem_class or sc.python_object or sc.kryo_class
    if what:
        spec["summary"] += f" Problem object: {what}."
    if sc.suggestions:
        spec["attributes"]["suggestions"] = sc.suggestions
    return spec


def _ser(
    rid: str,
    name: str,
    kinds: tuple[str, ...],
    hyp: str,
    desc: str,
    remediation: str,
    *,
    sev: Severity = Severity.HIGH,
    conf: float = 0.85,
    category: Category = Z,
) -> Rule:
    return exception_rule(
        rid,
        name,
        kinds=kinds,
        hypothesis=hyp,
        category=category,
        severity=sev,
        confidence=conf,
        refine=_context,
        description=desc,
        remediation=remediation,
        remediation_kind="code",
        verification="The job runs without the serialization error.",
        groups=("serialization",),
    )


SER001 = _ser(
    "SER001",
    "Task not serializable",
    ("task-not-serializable",),
    "task-not-serializable",
    "A closure sent to executors captured an object that Java serialization cannot handle.",
    "Create the object inside the function (mapPartitions/foreachPartition), mark the field transient, or make the class Serializable.",
)
SER002 = _ser(
    "SER002",
    "Python object could not be pickled",
    ("pickle-failure",),
    "pickle-failure",
    "cloudpickle could not serialize a UDF or closure (it references SparkSession, a lock, a connection or a local object).",
    "Do not reference SparkSession/DataFrames in UDFs; create clients inside the function; move nested functions to module level.",
)
SER003 = _ser(
    "SER003",
    "Kryo buffer overflow",
    ("kryo-buffer-overflow",),
    "kryo-buffer",
    "A record or task result did not fit in spark.kryoserializer.buffer.max.",
    "Raise spark.kryoserializer.buffer.max (up to 2047m) or reduce record size.",
    sev=Severity.MEDIUM,
)
SER004 = _ser(
    "SER004",
    "Kryo class not registered",
    ("kryo-unregistered",),
    "kryo-registration",
    "spark.kryo.registrationRequired=true and a class was not registered.",
    "Add the class to spark.kryo.classesToRegister or a KryoRegistrator.",
    sev=Severity.MEDIUM,
)
SER005 = _ser(
    "SER005",
    "Arrow conversion failed",
    ("arrow-conversion",),
    "arrow-conversion",
    "Converting between Spark and pandas/Arrow failed for a column type or mixed-type values.",
    "Cast the column to a supported type first; check the PyArrow version; set spark.sql.execution.arrow.pyspark.fallback.enabled only to diagnose.",
    sev=Severity.MEDIUM,
    conf=0.75,
)
SER006 = _ser(
    "SER006",
    "Python worker stream could not be unpickled",
    ("unpickling-failure",),
    "unpickling-failure",
    "The JVM and Python worker disagreed on the data stream (version mismatch, or code printing to stdout in the worker).",
    "Align PySpark with the cluster's Spark version; remove print() to stdout from worker-side code.",
    conf=0.7,
)
SER007 = _ser(
    "SER007",
    "Serialized task exceeds the RPC limit",
    ("rpc-message-too-large",),
    "rpc-message-too-large",
    "A serialized task was larger than spark.rpc.message.maxSize.",
    "Broadcast large values instead of capturing them in closures; raise spark.rpc.message.maxSize only as a stopgap.",
    sev=Severity.MEDIUM,
)
SER009 = _ser(
    "SER009",
    "Class versions differ between driver and executors",
    ("invalid-class",),
    "serial-version-mismatch",
    "InvalidClassException (serialVersionUID mismatch): driver and executors loaded different versions of a class.",
    "Ship one version of the jar to both (spark.jars / --packages) and remove stale copies from executor classpaths.",
    category=Category.DEPENDENCY,
)
SER010 = _ser(
    "SER010",
    "Pandas UDF output does not match its declared schema",
    ("pandas-udf-schema",),
    "pandas-udf-schema",
    "A pandas UDF returned a different number of columns/rows or types than declared.",
    "Make the function return exactly the declared schema (column names and order, one output per input for scalar UDFs).",
    sev=Severity.MEDIUM,
    conf=0.9,
)


@rule(
    "SER008",
    "Large task binaries broadcast",
    category=Z,
    severity=Severity.LOW,
    confidence=0.6,
    description="The driver logged 'Broadcasting large task binary': task closures are big, which costs driver memory and network.",
    requires={"logs"},
    hypothesis="large-closure",
    role=FindingRole.CONTRIBUTING,
    remediation="Move large captured objects into broadcast variables.",
    groups=("serialization",),
)
def large_binary(ctx: RuleContext) -> Iterator[Finding]:
    recs = ctx.log_records("broadcast-large")
    if recs:
        sizes = [r.signal_groups.get("broadcast-large", {}).get("size") for r in recs]
        yield ctx.finding(
            "driver",
            f"{len(recs)} large task binaries broadcast (e.g. {next((s for s in sizes if s), 'unknown size')}).",
            evidence=[ctx.log_evidence(r) for r in recs[:3]],
        )
