"""Data-quality rules (DQ001-DQ014)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...analyzers.dataquality import files_in_error, is_widening
from ...exception_intelligence.analyzer import ExceptionGroup
from ...models.common import Category, FindingRole, Severity, SourceType
from ...models.findings import Finding
from ..base import Rule, rule
from ..context import RuleContext
from ..helpers import exception_rule

Q = Category.DATA_QUALITY
_PREVENT = "Validate inputs against a data contract (sparkforensics DataContract) before heavy processing."


def _deterministic(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any]:
    """Data errors repeat on the same partitions across attempts; transient errors do not."""
    if spec["attributes"]["max_attempts_per_partition"] >= 2:
        spec["confidence"] = min(0.97, spec["confidence"] + 0.05)
    files = []
    for g in groups[:3]:
        files += files_in_error(g.message)
        for o in g.occurrences[:3]:
            ev = ctx.store.get(o.evidence_id)
            if ev is not None:
                files += files_in_error(ev.summary)
    if files:
        spec["attributes"]["files"] = list(dict.fromkeys(files))[:10]
    return spec


def _dq(
    rid: str,
    name: str,
    kinds: tuple[str, ...],
    hyp: str,
    desc: str,
    remediation: str,
    *,
    sev: Severity = Severity.HIGH,
    conf: float = 0.85,
) -> Rule:
    return exception_rule(
        rid,
        name,
        kinds=kinds,
        hypothesis=hyp,
        category=Q,
        severity=sev,
        confidence=conf,
        refine=_deterministic,
        description=desc,
        remediation=remediation,
        prevention=_PREVENT,
        remediation_kind="data",
        verification="Reprocess the affected input; the same partitions complete.",
        groups=("dataquality",),
    )


DQ001 = _dq(
    "DQ001",
    "Input schema does not match the expected schema",
    ("schema-mismatch",),
    "schema-mismatch",
    "Files read by the job have column types that differ from the table or read schema (Parquet conversion errors, merge failures).",
    "Find the files written with the other type (the error names one), rewrite them, or read with an explicit compatible schema. "
    "Avoid spark.sql.parquet.mergeSchema on mixed data.",
)
DQ002 = _dq(
    "DQ002",
    "Malformed input records",
    ("malformed-record",),
    "malformed-records",
    "Records could not be parsed with the declared schema and the reader is in FAILFAST mode.",
    "Read with mode=PERMISSIVE and a columnNameOfCorruptRecord column to quarantine bad rows, then fix the producer.",
)
DQ003 = _dq(
    "DQ003",
    "Corrupt or truncated input file",
    ("corrupt-file",),
    "corrupt-input-file",
    "An input file could not be read (bad footer, unexpected EOF, checksum failure).",
    "Identify the file from the error, restore or rewrite it. spark.sql.files.ignoreCorruptFiles=true skips such files "
    "but silently drops their data.",
)
DQ004 = _dq(
    "DQ004",
    "Invalid timestamp or date values",
    ("datetime-parse",),
    "invalid-timestamps",
    "Timestamp/date strings did not match the expected pattern, or behave differently in the Spark 3+ parser.",
    "Fix the pattern, use try_to_timestamp, or set spark.sql.legacy.timeParserPolicy only as a temporary measure.",
    sev=Severity.MEDIUM,
)
DQ005 = _dq(
    "DQ005",
    "Numeric overflow",
    ("arithmetic-overflow",),
    "numeric-overflow",
    "Values exceeded the target numeric type during arithmetic or casting.",
    "Widen the type (bigint, decimal(38,x)) or use try_add/try_multiply/try_cast.",
    sev=Severity.MEDIUM,
)
DQ006 = _dq(
    "DQ006",
    "Invalid character encoding",
    ("invalid-encoding",),
    "invalid-encoding",
    "Input bytes were not valid in the declared character encoding.",
    "Set the reader's encoding/charset option to the producer's encoding.",
    sev=Severity.MEDIUM,
    conf=0.8,
)
DQ007 = _dq(
    "DQ007",
    "Unexpected null values",
    ("null-value",),
    "unexpected-nulls",
    "Code or a NOT NULL constraint received null where a value was expected.",
    "Handle nulls explicitly (coalesce, filter, null checks in UDFs) or fix the producer.",
    sev=Severity.MEDIUM,
    conf=0.75,
)
DQ008 = _dq(
    "DQ008",
    "Division by zero",
    ("divide-by-zero",),
    "divide-by-zero",
    "A divisor was zero; in ANSI mode (default in Spark 4.0) this raises instead of returning null.",
    "Use try_divide or guard the divisor with a CASE expression.",
    sev=Severity.MEDIUM,
    conf=0.9,
)
DQ009 = _dq(
    "DQ009",
    "Values cannot be cast to the target type",
    ("cast-invalid-input",),
    "invalid-cast",
    "Input values could not be cast to the target type (ANSI cast).",
    "Clean the column or use try_cast; check upstream for format changes.",
    sev=Severity.MEDIUM,
    conf=0.85,
)
DQ010 = _dq(
    "DQ010",
    "Invalid partition values",
    ("invalid-partition-value",),
    "invalid-partition-values",
    "Partition directory values did not fit the partition column type, or partition layouts conflict.",
    "Fix the offending directories or declare the partition column type explicitly.",
    sev=Severity.MEDIUM,
    conf=0.8,
)


@rule(
    "DQ011",
    "Data contract violated",
    category=Q,
    severity=Severity.HIGH,
    confidence=0.85,
    description="An explicitly authorized contract check over a bounded sample found violations (missing columns, nulls, "
    "out-of-range or disallowed values). Counts only; raw values are not reported.",
    requires={"profile"},
    hypothesis="contract-violation",
    remediation="Fix the producer or update the contract; quarantine violating rows before processing.",
    verification="The contract check passes on the next delivery.",
    remediation_kind="data",
    groups=("dataquality",),
)
def contract(ctx: RuleContext) -> Iterator[Finding]:
    for res in ctx.inputs.contract_results:
        viol = res.get("violations") or []
        if not viol:
            continue
        eid = ctx.store.record(
            SourceType.DATA_PROFILE,
            str(res.get("dataset", "contract")),
            "contract-result",
            f"Contract check on {res.get('dataset')}: {len(viol)} violation(s) in a sample of {res.get('sample_size')} rows.",
            key=f"contract:{res.get('dataset')}",
            attributes={"violations": viol[:50], "sampled": res.get("sampled")},
        )
        rules_hit = sorted({f"{v.get('column')}:{v.get('rule')}" for v in viol})
        yield ctx.finding(
            f"dataset {res.get('dataset')}",
            f"{len(viol)} contract violation(s) in {res.get('dataset')}: {', '.join(rules_hit[:6])}.",
            evidence=[eid],
            confirming=True,
        )
        return


@rule(
    "DQ012",
    "Incompatible schema change upstream",
    category=Q,
    severity=Severity.HIGH,
    confidence=0.8,
    description="Schema history shows columns removed or retyped (non-widening) compared with an earlier snapshot.",
    requires={"profile"},
    hypothesis="incompatible-schema-evolution",
    remediation="Coordinate the change with the producer; add a compatibility layer (select/cast) or version the dataset.",
    verification="The current schema matches the expected one or differs only additively.",
    groups=("dataquality",),
)
def schema_evolution(ctx: RuleContext) -> Iterator[Finding]:
    for item in ctx.inputs.schema_diffs:
        d = item.get("diff") or {}
        removed = d.get("removed") or {}
        retyped = {k: v for k, v in (d.get("type_changed") or {}).items() if not is_widening(str(v[0]), str(v[1]))}
        if removed or retyped:
            eid = ctx.store.record(
                SourceType.DATA_PROFILE,
                str(item.get("dataset", "schema")),
                "schema-diff",
                f"Schema of {item.get('dataset')} changed: {len(removed)} removed, {len(retyped)} retyped column(s).",
                key=f"schema:{item.get('dataset')}:{item.get('to', '')}",
                attributes={"diff": d},
            )
            yield ctx.finding(
                f"dataset {item.get('dataset')}",
                f"{item.get('dataset')}: removed {sorted(removed)[:5]}, retyped "
                f"{ {k: list(v) for k, v in list(retyped.items())[:5]} }.",
                evidence=[eid],
            )
            return


@rule(
    "DQ013",
    "Duplicate or unexpected-cardinality keys",
    category=Q,
    severity=Severity.MEDIUM,
    confidence=0.75,
    description="A key profile shows duplicates in a column expected to be unique, which multiplies rows in joins.",
    requires={"profile"},
    hypothesis="duplicate-records",
    params={"max_duplicate_fraction": 0.0},
    remediation="Deduplicate the key before joining or fix the producer.",
    groups=("dataquality",),
)
def duplicates(ctx: RuleContext) -> Iterator[Finding]:
    for prof in ctx.inputs.profiles:
        total = float(prof.get("total") or 0)
        dupes = float(prof.get("duplicate_count") or 0)
        if prof.get("expected_unique") and total and dupes / total > float(ctx.param("max_duplicate_fraction")):
            eid = ctx.store.record(
                SourceType.DATA_PROFILE,
                str(prof.get("dataset", "profile")),
                "key-profile",
                f"{int(dupes)} duplicate key(s) in {prof.get('column')}.",
                key=f"dupes:{prof.get('dataset')}:{prof.get('column')}",
                attributes={"total": total, "duplicates": dupes},
            )
            yield ctx.finding(
                f"column {prof.get('column')}",
                f"{int(dupes)} of {int(total)} sampled keys in {prof.get('column')} are duplicates.",
                evidence=[eid],
            )
            return


@rule(
    "DQ014",
    "Failing input files named in errors",
    category=Q,
    severity=Severity.INFO,
    confidence=0.8,
    description="Data-quality errors name the input files or paths involved; listing them localizes the bad input.",
    requires={"exceptions"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("dataquality",),
)
def failing_files(ctx: RuleContext) -> Iterator[Finding]:
    kinds = (
        "schema-mismatch",
        "malformed-record",
        "corrupt-file",
        "datetime-parse",
        "cast-invalid-input",
        "invalid-encoding",
    )
    files: list[str] = []
    ev: list[str | None] = []
    for g in ctx.exceptions.with_kind(*kinds):
        found = files_in_error(g.message) + [
            f for e in g.representative.all_exceptions() for f in files_in_error(e.message)
        ]
        if found:
            files += found
            ev += ctx.group_evidence(g, 2)
    files = list(dict.fromkeys(files))
    if files:
        yield ctx.finding(
            "input files",
            f"Errors name {len(files)} input file(s)/path(s): {', '.join(files[:5])}.",
            evidence=ev,
            attributes={"files": files[:50]},
        )
