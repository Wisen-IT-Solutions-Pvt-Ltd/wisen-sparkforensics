"""Evidence-quality rules (EVD001-EVD009): what the investigation could not see."""

from __future__ import annotations

from collections.abc import Callable, Iterator

from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ..base import CheckFn, Rule, rule
from ..context import RuleContext

U = Category.UNKNOWN


def _limit(
    rid: str, name: str, desc: str, *, requires: set[str] | None = None, role: FindingRole = FindingRole.LIMITATION
) -> Callable[[CheckFn], Rule]:
    def deco(fn: CheckFn) -> Rule:
        return rule(
            rid,
            name,
            category=U,
            severity=Severity.INFO,
            confidence=1.0,
            description=desc,
            requires=requires or {"events"},
            role=role,
            remediation="",
            groups=("evidence",),
            priority=900,
        )(fn)

    return deco


@_limit(
    "EVD001",
    "Event log is incomplete",
    "The log has no ApplicationEnd: either the application is still running or the driver stopped "
    "before writing its end. Events after the last record are unknown, not absent.",
)
def incomplete(ctx: RuleContext) -> Iterator[Finding]:
    m = ctx.model
    if (m.jobs or m.stages) and not m.app.ended and ctx.inputs.has_event_source:
        yield ctx.finding(
            "event log",
            "No ApplicationEnd event" + (" (log marked in progress)." if m.diagnostics.in_progress else "."),
            evidence=[ctx.ev("app")],
        )


@_limit("EVD002", "Malformed event-log records", "Some lines could not be parsed and were skipped.")
def malformed(ctx: RuleContext) -> Iterator[Finding]:
    d = ctx.model.diagnostics
    if d.malformed_lines:
        yield ctx.finding(
            "event log",
            f"{d.malformed_lines} malformed record(s) skipped"
            + (" (truncated final line)." if d.truncated_final_line else "."),
            evidence=[ctx.ev("app")],
            attributes={"examples": d.malformed_examples[:3]},
        )


@_limit(
    "EVD003",
    "Unknown event types",
    "The log contains event types this version does not interpret (newer Spark or "
    "vendor events). They were counted and samples preserved.",
    role=FindingRole.OBSERVATION,
)
def unknown(ctx: RuleContext) -> Iterator[Finding]:
    d = ctx.model.diagnostics
    if d.unknown_events:
        yield ctx.finding(
            "event log",
            f"{sum(d.unknown_events.values())} event(s) of {len(d.unknown_events)} unknown type(s): "
            f"{', '.join(sorted(d.unknown_events)[:5])}.",
            evidence=[ctx.ev("app")],
            attributes={"types": d.unknown_events},
        )


@_limit(
    "EVD004",
    "Clock skew between sources",
    "Executor logs and the event log disagree on the time of the same task starts; "
    "times from those logs are corrected by the estimated offset.",
    requires={"logs", "tasks"},
    role=FindingRole.OBSERVATION,
)
def skew(ctx: RuleContext) -> Iterator[Finding]:
    from ...correlation.engine import estimate_clock_offsets

    offs = estimate_clock_offsets(ctx.model, ctx.logs)
    big = {k: v for k, v in offs.items() if abs(v.offset_ms) > ctx.skew_ms}
    if big:
        yield ctx.finding(
            "clocks",
            "Estimated clock offsets vs the driver: "
            + ", ".join(f"{k} {v.offset_ms:+.0f} ms (n={v.samples})" for k, v in big.items())
            + ".",
            evidence=[ctx.ev("app")],
            attributes={"offsets": {k: v.offset_ms for k, v in offs.items()}},
        )


@_limit(
    "EVD005",
    "No logs for lost executors",
    "Executors were lost but no executor logs were provided; the reason they "
    "stopped may only be visible there or in the cluster manager.",
    requires={"executors"},
)
def missing_exec_logs(ctx: RuleContext) -> Iterator[Finding]:
    lost = [v.id for v in ctx.executors.unexpected()]
    have = {s.role.split(":", 1)[1] for s in ctx.logs if s.role.startswith("executor:")}
    missing = [x for x in lost if x not in have]
    if missing and not ctx.platform_events:
        yield ctx.finding(
            "evidence",
            f"No executor logs or platform records for lost executor(s) {', '.join(missing[:8])}.",
            evidence=[ctx.ev(f"executor:{x}") for x in missing[:5]],
        )


@_limit(
    "EVD006",
    "No failure observed",
    "No failed job, stage, task, streaming query or provided exception was found.",
    role=FindingRole.OBSERVATION,
)
def no_failure(ctx: RuleContext) -> Iterator[Finding]:
    if not ctx.failure_observed and not ctx.model.removed_executors:
        yield ctx.finding(
            "application", "No failures were recorded in the provided evidence.", evidence=[ctx.ev("app")]
        )


@_limit(
    "EVD007",
    "Stack traces truncated",
    "Some stack traces were cut ('... N more' without the referenced frames, or "
    "the size limit), so the deepest cause may be missing.",
    requires={"exceptions"},
)
def truncated(ctx: RuleContext) -> Iterator[Finding]:
    tasks = [
        t
        for t in ctx.model.task_failures
        if "[truncated" in (t.stack_trace or "") or "[truncated" in (t.description or "")
    ]
    groups = [
        g for g in ctx.exceptions.groups.values() if any("[truncated" in e.message for e in g.representative.chain())
    ]
    if tasks or groups:
        yield ctx.finding(
            "exceptions",
            f"{len(tasks)} task failure(s) and {len(groups)} exception signature(s) come from truncated traces.",
            evidence=[ctx.ev(f"task:{t.task_id}") for t in tasks[:5]] or [ctx.ev("app")],
        )


@_limit(
    "EVD008",
    "Task failure details capped",
    "More failed task attempts occurred than are kept with full detail "
    "(limits.max_task_failures); counts stay exact, details are a sample.",
    requires={"tasks"},
)
def capped(ctx: RuleContext) -> Iterator[Finding]:
    d = ctx.model.diagnostics
    if d.task_failures_dropped:
        yield ctx.finding(
            "task failures",
            f"{d.task_failures_dropped} failed attempt(s) beyond the detail limit.",
            evidence=[ctx.ev("app")],
        )


@_limit(
    "EVD009",
    "Parsing stopped at a limit",
    "A size, event-count or time budget stopped parsing early; later evidence was not read.",
)
def limit(ctx: RuleContext) -> Iterator[Finding]:
    d = ctx.model.diagnostics
    if d.limit_reached:
        yield ctx.finding("event log", d.limit_reached, evidence=[ctx.ev("app")])
