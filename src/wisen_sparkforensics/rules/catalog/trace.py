"""Transformation-trace rules (TRC001-TRC002), using an explicitly recorded pipeline trace."""

from __future__ import annotations

from collections.abc import Iterator

from ...models.common import Category, FindingRole, Severity, SourceType
from ...models.findings import Finding
from ..base import rule
from ..context import RuleContext


@rule(
    "TRC001",
    "Failed action localized in the pipeline trace",
    category=Category.APPLICATION_CODE,
    severity=Severity.INFO,
    confidence=0.8,
    description="A traced action failed; the trace names the transformation whose call site appears in the stack trace, "
    "or lists the upstream transformations that could be responsible.",
    requires={"trace"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("tracing",),
)
def localized(ctx: RuleContext) -> Iterator[Finding]:
    trace = ctx.inputs.trace
    for a in trace.failed_actions():
        loc = a.localization or {}
        eid = ctx.store.record(
            SourceType.TRACE,
            trace.name,
            "trace-action-failed",
            f"Action {a.action} at {a.callsite.get('file')}:{a.callsite.get('line')} failed: {(a.error or {}).get('message', '')}",
            key=a.id,
            time_ms=a.end_ms,
            attributes={"localization": loc, "error": a.error},
        )
        if loc.get("exact"):
            n = trace.nodes[loc["node"]]
            msg = f"Failure in action {a.action} traced to {n.op} '{n.name}' at {n.callsite.get('file')}:{n.callsite.get('line')}."
        else:
            msg = (
                f"Action {a.action} failed; {len(loc.get('candidates', []))} upstream transformation(s) are candidates "
                "(Spark may have fused them)."
            )
        yield ctx.finding(f"trace {trace.name}", msg, evidence=[eid])
        return


@rule(
    "TRC002",
    "Transformation failed while the plan was built",
    category=Category.SQL,
    severity=Severity.HIGH,
    confidence=0.9,
    description="A traced transformation raised during plan construction (analysis), before any distributed execution. "
    "The cause is in the query definition (columns, types, functions), not in the data or the cluster.",
    requires={"trace"},
    hypothesis="sql-unresolved-column",
    remediation="Fix the transformation at the recorded call site; analysis errors name the unresolved object.",
    verification="The pipeline builds without errors.",
    groups=("tracing", "sql"),
)
def construction(ctx: RuleContext) -> Iterator[Finding]:
    trace = ctx.inputs.trace
    for n in trace.nodes.values():
        if n.error and n.error.get("stage") == "construction":
            eid = ctx.store.record(
                SourceType.TRACE,
                trace.name,
                "trace-construction-error",
                f"{n.op} at {n.callsite.get('file')}:{n.callsite.get('line')} raised {n.error.get('class')}: {n.error.get('message')}",
                key=n.id,
                attributes={"error": n.error, "callsite": n.callsite},
            )
            yield ctx.finding(
                f"transformation {n.id}",
                f"{n.op} at {n.callsite.get('file')}:{n.callsite.get('line')} failed during analysis: "
                f"{n.error.get('message', '')[:200]}",
                evidence=[eid],
                confirming=True,
            )
            return
