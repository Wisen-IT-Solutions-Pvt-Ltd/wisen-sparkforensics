"""Performance (PERF001-PERF008) and application-code (APP001-APP007) rules."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...anomalies.detectors import DetectorConfig, detect
from ...comparison.summary import normalize_stage_name, workload_fingerprint
from ...exception_intelligence.analyzer import ExceptionGroup
from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import fmt_ms, fmt_pct
from ..base import rule
from ..context import RuleContext
from ..helpers import exception_rule

R = Category.PERFORMANCE
A = Category.APPLICATION_CODE


def _same_workload(ctx: RuleContext) -> bool:
    b = ctx.inputs.baseline
    return b is not None and b.workload_fingerprint == workload_fingerprint(ctx.model)


@rule(
    "PERF001",
    "Run much slower than the baseline",
    category=R,
    severity=Severity.MEDIUM,
    confidence=0.8,
    description="The application took much longer than the baseline run of the same workload (same workload fingerprint).",
    requires={"baseline", "events"},
    hypothesis="performance-regression",
    params={"factor": 1.5, "min_increase_ms": 60_000},
    remediation="See stage regressions (PERF006), configuration drift (CFG*) and input size differences in the comparison.",
    verification="Duration returns within 20% of the baseline.",
    contradiction="different input volumes explain proportional differences; compare input bytes",
    groups=("performance", "comparison"),
)
def regression(ctx: RuleContext) -> Iterator[Finding]:
    b = ctx.inputs.baseline
    cur = ctx.model.app.duration_ms
    if b is None or not _same_workload(ctx) or not b.duration_ms or not cur:
        return
    if cur >= float(ctx.param("factor")) * b.duration_ms and cur - b.duration_ms >= float(ctx.param("min_increase_ms")):
        inp_now = sum(s.input_bytes for s in ctx.model.stages)
        ratio_in = inp_now / b.input_bytes if b.input_bytes else None
        contra = []
        if ratio_in and ratio_in >= 0.8 * cur / b.duration_ms:
            contra.append(
                ctx.derive(
                    f"Input grew {ratio_in:.1f}x, in line with the slowdown.",
                    key="input-growth",
                    derived_from=[ctx.ev("app")],
                )
            )
        yield ctx.finding(
            "application",
            f"Duration {fmt_ms(cur)} vs baseline {fmt_ms(b.duration_ms)} ({cur / b.duration_ms:.1f}x).",
            evidence=[ctx.ev("app")],
            contradicting=contra,
            confidence=0.5 if contra else 0.8,
        )


@rule(
    "PERF002",
    "Long gaps with no Spark work",
    category=R,
    severity=Severity.LOW,
    confidence=0.7,
    description="The application had long periods with no job running (driver-side work, waiting, sleeps).",
    requires={"events"},
    hypothesis="execution-gaps",
    params={"min_gap_ms": 300_000},
    remediation="Profile the driver code between actions (pandas work, external calls, collect + loops).",
    groups=("performance",),
)
def gaps(ctx: RuleContext) -> Iterator[Finding]:
    from ...timeline.engine import job_gaps

    gs = job_gaps(ctx.model, float(ctx.param("min_gap_ms")))
    if gs:
        worst = max(gs, key=lambda g: g.duration_ms)
        yield ctx.finding(
            "driver",
            f"{len(gs)} gap(s) with no running job; longest {fmt_ms(worst.duration_ms)}.",
            evidence=[
                ctx.derive(
                    "Idle gap between jobs.",
                    key=f"gap:{worst.start_ms}",
                    derived_from=[ctx.ev("app")],
                    time_ms=worst.start_ms,
                    attributes={"start_ms": worst.start_ms, "end_ms": worst.end_ms},
                )
            ],
            time_ms=worst.start_ms,
        )


@rule(
    "PERF003",
    "One stage dominates the run",
    category=R,
    severity=Severity.INFO,
    confidence=0.8,
    description="A single stage accounted for most of the application's wall-clock time.",
    requires={"events"},
    hypothesis="critical-path-stage",
    role=FindingRole.OBSERVATION,
    params={"min_share": 0.6, "min_app_ms": 600_000},
    remediation="",
    groups=("performance",),
)
def critical(ctx: RuleContext) -> Iterator[Finding]:
    dur = ctx.model.app.duration_ms
    if not dur or dur < float(ctx.param("min_app_ms")):
        return
    st = max(ctx.model.stages, key=lambda s: s.duration_ms or 0, default=None)
    if st and st.duration_ms and st.duration_ms / dur >= float(ctx.param("min_share")):
        yield ctx.finding(
            f"stage {st.key}",
            f"Stage {st.key} ({st.name}) took {fmt_pct(st.duration_ms / dur)} of the run.",
            evidence=[ctx.ev("app")],
            components={"stage": st.key},
        )


@rule(
    "PERF004",
    "Executors mostly idle",
    category=R,
    severity=Severity.LOW,
    confidence=0.6,
    description="Task time was a small fraction of the executor core time available (cores x executor lifetime).",
    requires={"tasks", "executors"},
    hypothesis="low-utilization",
    params={"max_utilization": 0.2, "min_core_hours": 1.0},
    remediation="Enable dynamic allocation, reduce executor count, or overlap independent jobs.",
    groups=("performance",),
)
def utilization(ctx: RuleContext) -> Iterator[Finding]:
    end = ctx.model.app.end_ms or ctx.model.diagnostics.last_event_ms
    core_ms = 0.0
    for e in ctx.model.worker_executors:
        if e.added_ms and e.cores:
            core_ms += e.cores * ((e.removed_ms or end or e.added_ms) - e.added_ms)
    task_ms = sum(s.run_time_ms for s in ctx.model.stages)
    if core_ms >= float(ctx.param("min_core_hours")) * 3.6e6 and task_ms / core_ms <= float(
        ctx.param("max_utilization")
    ):
        yield ctx.finding(
            "executors",
            f"Executors were busy {fmt_pct(task_ms / core_ms)} of their core time.",
            evidence=[ctx.ev("app")],
        )


def _history_values(ctx: RuleContext, attr: str) -> list[float]:
    fp = workload_fingerprint(ctx.model)
    return [
        float(getattr(h, attr))
        for h in ctx.inputs.history
        if h.workload_fingerprint == fp and getattr(h, attr) is not None
    ]


@rule(
    "PERF005",
    "Run duration anomalous for this workload",
    category=R,
    severity=Severity.MEDIUM,
    confidence=0.7,
    description="Compared with earlier runs of the same workload, this run's duration is a statistical outlier (robust "
    "modified z-score, then IQR).",
    requires={"history", "events"},
    hypothesis="duration-anomaly",
    params={"min_samples": 5},
    remediation="Compare with a normal run (sparkforensics compare) to find what changed.",
    confidence_note="an anomaly is evidence of change, not of its cause",
    groups=("performance", "anomaly"),
)
def duration_anomaly(ctx: RuleContext) -> Iterator[Finding]:
    vals = _history_values(ctx, "duration_ms")
    cur = ctx.model.app.duration_ms
    a = detect("duration_ms", vals, cur, cfg=DetectorConfig(min_samples=int(ctx.param("min_samples")))) if cur else None
    if a is not None:
        yield ctx.finding(
            "application",
            f"Duration {fmt_ms(cur)}: {a.explanation} ({len(vals)} earlier runs).",
            evidence=[ctx.derive(a.explanation, key="dur-anom", derived_from=[ctx.ev("app")], attributes=a.to_dict())],
        )


@rule(
    "PERF006",
    "Stage much slower than in the baseline",
    category=R,
    severity=Severity.MEDIUM,
    confidence=0.75,
    description="A stage with the same call site took much longer than in the baseline run.",
    requires={"baseline", "events"},
    hypothesis="stage-regression",
    params={"factor": 2.0, "min_increase_ms": 60_000},
    remediation="Compare the stage's input, shuffle and task-time distribution with the baseline.",
    groups=("performance", "comparison"),
)
def stage_regression(ctx: RuleContext) -> Iterator[Finding]:
    b = ctx.inputs.baseline
    if b is None or not _same_workload(ctx):
        return
    cur: dict[str, float] = {}
    for st in ctx.model.stages:
        sig = normalize_stage_name(st.name)
        cur[sig] = cur.get(sig, 0.0) + (st.duration_ms or 0)
    worst = None
    for sig, d in cur.items():
        base = b.stage_summaries.get(sig)
        if (
            base
            and base.duration_ms
            and d >= float(ctx.param("factor")) * base.duration_ms
            and d - base.duration_ms >= float(ctx.param("min_increase_ms"))
        ):
            if worst is None or d / base.duration_ms > worst[1] / worst[2]:
                worst = (sig, d, base.duration_ms)
    if worst:
        yield ctx.finding(
            f"stage '{worst[0]}'",
            f"Stage '{worst[0]}' took {fmt_ms(worst[1])} vs {fmt_ms(worst[2])} in the baseline.",
            evidence=[ctx.ev("app")],
        )


@rule(
    "PERF007",
    "Too few cores for the number of tasks",
    category=R,
    severity=Severity.LOW,
    confidence=0.55,
    description="Large stages ran many waves of tasks because total executor cores were few compared with task counts.",
    requires={"tasks", "executors"},
    hypothesis="insufficient-parallelism",
    params={"min_waves": 10, "min_stage_ms": 600_000},
    remediation="Add executors or cores, or let dynamic allocation scale up for large stages.",
    groups=("performance",),
)
def waves(ctx: RuleContext) -> Iterator[Finding]:
    cores = sum(e.cores or 0 for e in ctx.model.worker_executors)
    if not cores:
        return
    for st in ctx.model.stages:
        if (st.duration_ms or 0) >= float(ctx.param("min_stage_ms")) and st.num_tasks / cores >= float(
            ctx.param("min_waves")
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"Stage {st.key} had {st.num_tasks} tasks for {cores} cores ({st.num_tasks / cores:.0f} waves).",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "PERF008",
    "Failure rate anomalous for this workload",
    category=Category.UNKNOWN,
    severity=Severity.MEDIUM,
    confidence=0.65,
    description="The share of failed tasks is far above earlier runs of the same workload.",
    requires={"history", "tasks"},
    hypothesis="failure-rate-anomaly",
    role=FindingRole.CONTRIBUTING,
    params={"min_samples": 5},
    remediation="Investigate what changed since the last normal run.",
    groups=("anomaly",),
)
def failure_anomaly(ctx: RuleContext) -> Iterator[Finding]:
    fp = workload_fingerprint(ctx.model)
    hist = [h.failed_tasks / h.tasks for h in ctx.inputs.history if h.workload_fingerprint == fp and h.tasks]
    tasks = sum(s.tasks_ended for s in ctx.model.stages)
    if not tasks:
        return
    cur = sum(s.failed for s in ctx.model.stages) / tasks
    a = detect(
        "failed_task_rate",
        hist,
        cur,
        cfg=DetectorConfig(min_samples=int(ctx.param("min_samples")), min_relative_change=0.5),
    )
    if a is not None and cur > 0:
        yield ctx.finding(
            "tasks",
            f"Failed task rate {fmt_pct(cur)}: {a.explanation}.",
            evidence=[ctx.derive(a.explanation, key="fail-anom", derived_from=[ctx.ev("app")], attributes=a.to_dict())],
        )


# ---------------------------------------------------------------------- application code
def _is_udf(g: ExceptionGroup) -> bool:
    return "executor" in g.scopes and any(e.class_name.endswith("PythonException") for e in g.representative.chain())


def _user(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any] | None:
    if not any(g.user_code for g in groups):
        return None
    frame = spec["attributes"].get("relevant_frame")
    if frame:
        spec["summary"] += f" Raised at {frame['module']}:{frame.get('line') or '?'} in {frame['function']}."
    return spec


def _udf(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any] | None:
    hits = [g for g in groups if _is_udf(g)]
    if not hits:
        return None
    return _user(ctx, hits, spec)


def _non_udf(ctx: RuleContext, groups: list[ExceptionGroup], spec: dict[str, Any]) -> dict[str, Any] | None:
    """Executor-side Python UDF failures are APP002's; this rule covers the rest of the application code."""
    rest = [g for g in groups if not _is_udf(g)]
    if not rest:
        return None
    return _user(ctx, rest, spec)


APP001 = exception_rule(
    "APP001",
    "Application code raised an exception",
    kinds=("user-python-error",),
    hypothesis="user-code-exception",
    category=A,
    severity=Severity.HIGH,
    confidence=0.75,
    refine=_non_udf,
    description="An exception was raised by application code (the relevant frame is in user files, not Spark or libraries).",
    remediation="Fix the code at the reported frame; add handling for the input that triggers it.",
    verification="The failing input processes without the exception.",
    remediation_kind="code",
    groups=("application",),
)
APP002 = exception_rule(
    "APP002",
    "A Python UDF failed on executors",
    kinds=("user-python-error", "null-value", "cast-invalid-input"),
    hypothesis="udf-exception",
    category=A,
    severity=Severity.HIGH,
    confidence=0.8,
    refine=_udf,
    description="A Python UDF raised an exception inside a task (PythonException from the worker).",
    remediation="Make the UDF handle the failing values (None, unexpected formats), or replace it with built-in functions.",
    verification="The UDF runs over the failing partition.",
    remediation_kind="code",
    groups=("application", "python"),
)
APP003 = exception_rule(
    "APP003",
    "An assertion failed",
    kinds=("assertion",),
    hypothesis="assertion-failure",
    category=A,
    severity=Severity.MEDIUM,
    confidence=0.85,
    description="An assert in application or library code failed.",
    remediation="Read the assertion message; it states the violated assumption.",
    verification="The assertion holds in the rerun.",
    remediation_kind="code",
    groups=("application",),
)
APP005 = exception_rule(
    "APP005",
    "Stack overflow or recursion limit",
    kinds=("stack-overflow",),
    hypothesis="recursion-error",
    category=A,
    severity=Severity.HIGH,
    confidence=0.8,
    description="StackOverflowError or RecursionError: very deep plans/lineage or recursive code.",
    remediation="Checkpoint long lineages, avoid building plans in long loops, or raise -Xss for the driver/executors.",
    verification="The job completes without stack errors.",
    remediation_kind="code",
    groups=("application",),
)
APP006 = exception_rule(
    "APP006",
    "Invalid argument or state in code",
    kinds=("illegal-argument",),
    hypothesis="user-code-exception",
    category=A,
    severity=Severity.MEDIUM,
    confidence=0.55,
    description="IllegalArgumentException/IllegalStateException: code or configuration passed an invalid value.",
    remediation="The message names the invalid value; correct the call or setting.",
    verification="The call succeeds.",
    remediation_kind="code",
    groups=("application",),
)
APP007 = exception_rule(
    "APP007",
    "Process exited explicitly",
    kinds=("system-exit",),
    hypothesis="driver-code-failure",
    category=A,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Application code called sys.exit/System.exit with a non-zero code.",
    remediation="Find the exit call and the condition that triggers it.",
    verification="",
    remediation_kind="code",
    groups=("application",),
)


@rule(
    "APP004",
    "Driver failed before running any Spark job",
    category=A,
    severity=Severity.HIGH,
    confidence=0.75,
    description="The application failed in driver-side code before any job ran (configuration parsing, imports, input checks).",
    requires={"exceptions"},
    hypothesis="driver-code-failure",
    remediation="Fix the driver-side error shown in the stack trace.",
    verification="The application reaches its first Spark job.",
    groups=("application", "driver"),
)
def before_jobs(ctx: RuleContext) -> Iterator[Finding]:
    if ctx.model.jobs:
        return
    groups = [g for g in ctx.exceptions.sorted_groups() if "driver" in g.scopes]
    if groups:
        g = groups[0]
        yield ctx.finding(
            "driver",
            f"No Spark job ran; the driver raised {g.root_class}: {g.message[:200]}",
            evidence=ctx.group_evidence(g),
            confirming=True,
        )
