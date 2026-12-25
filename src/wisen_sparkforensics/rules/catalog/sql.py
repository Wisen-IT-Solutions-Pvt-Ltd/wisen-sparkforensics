"""SQL execution rules (SQL001-SQL015). SQL extracted from evidence is never executed."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ..base import Rule, rule
from ..context import RuleContext
from ..helpers import exception_rule

Q = Category.SQL
_VERIFY = "The query analyzes and runs in the rerun."


def _sqlx(
    rid: str,
    name: str,
    kinds: tuple[str, ...],
    hyp: str,
    desc: str,
    remediation: str,
    *,
    conf: float = 0.9,
    sev: Severity = Severity.HIGH,
    category: Category = Q,
    role: FindingRole | None = None,
) -> Rule:
    kw: dict[str, Any] = {"role": role} if role else {}
    return exception_rule(
        rid,
        name,
        kinds=kinds,
        hypothesis=hyp,
        category=category,
        severity=sev,
        confidence=conf,
        description=desc,
        remediation=remediation,
        verification=_VERIFY,
        remediation_kind="code",
        groups=("sql",),
        **kw,
    )


@rule(
    "SQL001",
    "SQL executions failed",
    category=Q,
    severity=Severity.HIGH,
    confidence=0.95,
    description="SQL executions ended with an error; each is linked to its jobs and stages.",
    requires={"sql"},
    hypothesis="sql-failure",
    role=FindingRole.SYMPTOM,
    remediation="",
    groups=("sql",),
)
def sql_failed(ctx: RuleContext) -> Iterator[Finding]:
    failed = ctx.sql.failed()
    if failed:
        v = failed[0]
        yield ctx.finding(
            f"sql {v.execution.execution_id}",
            f"{len(failed)} SQL execution(s) failed; first: {v.execution.execution_id} "
            f"({v.execution.description[:120] or 'no description'}), jobs {v.execution.job_ids}, failed stages {v.failed_stages}.",
            evidence=[ctx.ev(f"sql:{x.execution.execution_id}") for x in failed[:5]]
            + [ctx.ev(f"stage:{s}") for s in v.failed_stages[:3]],
            components={"sql": v.execution.execution_id},
        )


SQL002 = _sqlx(
    "SQL002",
    "Table or view not found",
    ("table-not-found",),
    "table-not-found",
    "The query references a table, view or schema that does not exist in the current catalog.",
    "Check the catalog/database the job uses (spark.sql.defaultCatalog, USE), whether the table is created upstream, and spelling.",
)
SQL003 = _sqlx(
    "SQL003",
    "Column cannot be resolved",
    ("unresolved-column",),
    "sql-unresolved-column",
    "The query references a column that is not in its input (upstream schema change or typo).",
    "Compare the input schema with the query; the error suggests near matches.",
)
SQL004 = _sqlx(
    "SQL004",
    "Query planning failed",
    ("planning-failure",),
    "planning-failure",
    "The optimizer or planner failed internally (INTERNAL_ERROR, iteration limits).",
    "Simplify the query to find the construct; report reproducible internal errors upstream.",
    conf=0.75,
)
SQL005 = _sqlx(
    "SQL005",
    "Unsupported operation",
    ("unsupported-operation",),
    "unsupported-operation",
    "The query uses something not supported in this context (streaming restrictions, data source limits, version).",
    "Rewrite the operation; check the feature's availability for your Spark version and source.",
    conf=0.8,
    sev=Severity.MEDIUM,
)
SQL006 = _sqlx(
    "SQL006",
    "Broadcast timed out",
    ("broadcast-timeout",),
    "broadcast-timeout",
    "Building a broadcast relation exceeded spark.sql.broadcastTimeout.",
    "Disable broadcast for the join (lower spark.sql.autoBroadcastJoinThreshold or remove hints) or speed up the build side.",
)
SQL009 = _sqlx(
    "SQL009",
    "SQL syntax error",
    ("parse-error",),
    "sql-parse-error",
    "The SQL text does not parse.",
    "Fix quoting and keywords; ANSI mode reserves more words.",
    sev=Severity.MEDIUM,
    conf=0.95,
)
SQL010 = _sqlx(
    "SQL010",
    "Ambiguous column reference",
    ("ambiguous-reference",),
    "ambiguous-reference",
    "A column name matches more than one input column.",
    "Alias both sides of the join and qualify column names.",
    sev=Severity.MEDIUM,
    conf=0.95,
)
SQL011 = _sqlx(
    "SQL011",
    "Write target already exists",
    ("path-already-exists",),
    "write-path-exists",
    "A write used save mode errorifexists and the target path or table exists.",
    "Choose the intended save mode (append/overwrite) explicitly.",
    sev=Severity.MEDIUM,
    conf=0.95,
    category=Category.STORAGE,
)
SQL012 = _sqlx(
    "SQL012",
    "Data type mismatch",
    ("datatype-mismatch",),
    "datatype-mismatch",
    "An expression or insert combines incompatible data types.",
    "Cast explicitly to the target types.",
    sev=Severity.MEDIUM,
)
SQL014 = _sqlx(
    "SQL014",
    "Write job failed",
    ("task-write-failed",),
    "sql-write-failure",
    "A write task failed while writing rows; the nested exception is the cause.",
    "See the nested exception's findings.",
    sev=Severity.HIGH,
    conf=0.85,
    category=Category.STORAGE,
    role=FindingRole.SYMPTOM,
)


@rule(
    "SQL007",
    "Cartesian or nested-loop join in a failing query",
    category=Q,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="A failing SQL execution contains BroadcastNestedLoopJoin or CartesianProduct, whose output can explode.",
    requires={"sql"},
    hypothesis="cartesian-join",
    role=FindingRole.CONTRIBUTING,
    remediation="Add an equi-join condition, or make sure the small side really is small.",
    groups=("sql",),
)
def cartesian(ctx: RuleContext) -> Iterator[Finding]:
    for v in ctx.sql.failed():
        bad = [j for j in v.joins_final if j.startswith(("BroadcastNestedLoopJoin", "CartesianProduct"))]
        if bad:
            yield ctx.finding(
                f"sql {v.execution.execution_id}",
                f"Failing SQL execution {v.execution.execution_id} uses {', '.join(bad)}.",
                evidence=[ctx.ev(f"sql:{v.execution.execution_id}") or ctx.ev("app")],
            )
            return


@rule(
    "SQL008",
    "Very complex failing query",
    category=Q,
    severity=Severity.LOW,
    confidence=0.5,
    description="A failing SQL execution has a very large physical plan.",
    requires={"sql"},
    hypothesis="query-complexity",
    role=FindingRole.CONTRIBUTING,
    params={"min_operators": 300},
    remediation="Split the query, persist intermediate results, or reduce generated columns.",
    groups=("sql",),
)
def complex_query(ctx: RuleContext) -> Iterator[Finding]:
    big = [v for v in ctx.sql.failed() if v.operator_count >= int(ctx.param("min_operators"))]
    if big:
        yield ctx.finding(
            f"sql {big[0].execution.execution_id}",
            f"Failing SQL execution {big[0].execution.execution_id} has {big[0].operator_count} operators.",
            evidence=[ctx.ev(f"sql:{big[0].execution.execution_id}") or ctx.ev("app")],
        )


@rule(
    "SQL013",
    "Adaptive execution changed the join strategy",
    category=Q,
    severity=Severity.INFO,
    confidence=0.9,
    description="AQE replaced join strategies at runtime (for example SortMergeJoin -> BroadcastHashJoin); the plan in "
    "explain() differs from what ran.",
    requires={"sql"},
    hypothesis="aqe-plan-change",
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("sql",),
)
def aqe_change(ctx: RuleContext) -> Iterator[Finding]:
    ch = [v for v in ctx.sql.executions if v.join_strategy_changed]
    if ch:
        v = ch[0]
        yield ctx.finding(
            f"sql {v.execution.execution_id}",
            f"{len(ch)} execution(s) changed join strategy; e.g. {v.execution.execution_id}: "
            f"{v.joins_initial} -> {v.joins_final}.",
            evidence=[ctx.ev("app")],
        )


@rule(
    "SQL015",
    "Failing operators identified from task stack traces",
    category=Q,
    severity=Severity.INFO,
    confidence=0.6,
    description="Stack traces of failed tasks name physical operator classes; this localizes the failure within the plan. "
    "Whole-stage code generation fuses operators, so this is an approximation.",
    requires={"sql", "tasks"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("sql",),
)
def operator_attribution(ctx: RuleContext) -> Iterator[Finding]:
    for v in ctx.sql.failed():
        if v.operator_hints:
            top = ", ".join(f"{k} ({n})" for k, n in v.operator_hints.most_common(3))
            yield ctx.finding(
                f"sql {v.execution.execution_id}",
                f"Failed tasks of SQL {v.execution.execution_id} were inside: {top}.",
                evidence=[ctx.ev(f"sql:{v.execution.execution_id}") or ctx.ev("app")],
                attributes={"operators": dict(v.operator_hints)},
            )
            return
