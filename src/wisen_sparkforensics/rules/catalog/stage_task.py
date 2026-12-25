"""Stage (STG001-STG009) and task (TASK001-TASK013) failure rules."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator

from ...models.common import Category, FindingRole, Severity
from ...models.findings import Finding
from ...utils.units import fmt_bytes, fmt_ms, fmt_pct
from ..base import Rule, rule
from ..context import RuleContext

U = Category.UNKNOWN


@rule(
    "STG001",
    "Stage aborted after repeated task failures",
    category=U,
    severity=Severity.HIGH,
    confidence=0.95,
    description="A stage failed because one task failed spark.task.maxFailures times. This is how a task-level cause becomes "
    "a job failure; the task's exception is the cause.",
    requires={"events"},
    hypothesis="stage-abort-task-failures",
    role=FindingRole.SYMPTOM,
    remediation="Fix the task failure (see the exception findings). Raising spark.task.maxFailures only helps for transient failures.",
    verification="The stage completes in the rerun.",
    groups=("stage",),
    priority=30,
)
def stage_aborted(ctx: RuleContext) -> Iterator[Finding]:
    fails = [f for f in ctx.stages.failures if f.kind == "task-failures-exceeded"]
    if not fails:
        return
    first = fails[0]
    yield ctx.finding(
        f"stage {first.stage.key}",
        f"{len(fails)} stage(s) aborted after task failures; first: stage {first.stage.key} ({first.stage.name}) "
        f"after a task failed {first.max_task_failures} time(s)"
        + (f"; {len(first.downstream_affected)} downstream stage(s) never ran." if first.downstream_affected else "."),
        evidence=[ctx.ev(f"stage:{f.stage.key}") for f in fails[:5]],
        components={"stage": first.stage.key},
        attributes={"initiating": first.initiating, "downstream": first.downstream_affected[:50]},
    )


@rule(
    "STG002",
    "Stages resubmitted after fetch failures",
    category=Category.SHUFFLE,
    severity=Severity.MEDIUM,
    confidence=0.9,
    description="Stages ran more than one attempt because shuffle inputs were lost and had to be recomputed.",
    requires={"events"},
    hypothesis="stage-retry",
    role=FindingRole.SYMPTOM,
    remediation="Resubmissions follow lost shuffle data; fix the executor loss or fetch failures.",
    verification="Each stage runs one attempt in the rerun.",
    groups=("stage", "shuffle"),
)
def stage_retries(ctx: RuleContext) -> Iterator[Finding]:
    retried = {sid: atts for sid, atts in ctx.stages.retried.items() if len(atts) > 1}
    if not retried:
        return
    keys = [f"{a.stage_id}.{a.attempt}" for atts in retried.values() for a in atts]
    yield ctx.finding(
        "stages",
        f"{len(retried)} stage(s) needed more than one attempt (up to {max(len(a) for a in retried.values())}).",
        evidence=ctx.evs(f"stage:{k}" for k in keys[:10]) or [ctx.ev("app")],
        attributes={"stages": {str(k): len(v) for k, v in retried.items()}},
    )


@rule(
    "STG003",
    "Stage failed after the maximum consecutive attempts",
    category=U,
    severity=Severity.CRITICAL,
    confidence=0.95,
    description="A stage was resubmitted spark.stage.maxConsecutiveAttempts times (default 4) and then aborted, usually "
    "after repeated fetch failures.",
    requires={"events"},
    hypothesis="stage-retry",
    role=FindingRole.SYMPTOM,
    remediation="The shuffle source keeps disappearing; fix executor loss (memory, preemption) or the shuffle service.",
    verification="No stage needs more than one attempt.",
    groups=("stage", "shuffle"),
)
def max_attempts(ctx: RuleContext) -> Iterator[Finding]:
    fails = [f for f in ctx.stages.failures if f.kind == "max-consecutive-attempts"]
    if fails:
        yield ctx.finding(
            f"stage {fails[0].stage.key}",
            f"Stage {fails[0].stage.stage_id} exhausted its consecutive attempts.",
            evidence=[ctx.ev(f"stage:{f.stage.key}") for f in fails],
            severity=Severity.CRITICAL,
        )


@rule(
    "STG004",
    "Stages cancelled as a consequence",
    category=U,
    severity=Severity.INFO,
    confidence=0.9,
    description="Stages were cancelled because their job failed or the application stopped; they are consequences, not causes.",
    requires={"events"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("stage",),
)
def cancelled(ctx: RuleContext) -> Iterator[Finding]:
    c = [f for f in ctx.stages.failures if f.kind == "cancelled"]
    if c:
        yield ctx.finding(
            "stages",
            f"{len(c)} stage(s) were cancelled as a consequence of another failure or a stop.",
            evidence=[ctx.ev(f"stage:{f.stage.key}") for f in c[:10]],
        )


@rule(
    "STG005",
    "Failure blocked downstream stages",
    category=U,
    severity=Severity.INFO,
    confidence=0.9,
    description="The initiating stage failure prevented downstream stages from running (impact analysis).",
    requires={"events"},
    role=FindingRole.OBSERVATION,
    params={"min_downstream": 1},
    remediation="",
    groups=("stage",),
)
def downstream(ctx: RuleContext) -> Iterator[Finding]:
    f = ctx.stages.initiating
    if f is not None and len(f.downstream_affected) >= int(ctx.param("min_downstream")):
        yield ctx.finding(
            f"stage {f.stage.key}",
            f"Stage {f.stage.key} failed first; {len(f.downstream_affected)} dependent stage(s) "
            f"did not complete: {', '.join(map(str, f.downstream_affected[:10]))}.",
            evidence=[ctx.ev(f"stage:{f.stage.key}")],
            components={"stage": f.stage.key},
        )


@rule(
    "STG006",
    "Retry attempt much slower than the first attempt",
    category=Category.PERFORMANCE,
    severity=Severity.LOW,
    confidence=0.7,
    description="A resubmitted stage attempt took much longer than the original attempt.",
    requires={"events"},
    role=FindingRole.OBSERVATION,
    params={"factor": 3.0, "min_ms": 60_000},
    remediation="",
    groups=("stage", "performance"),
)
def slow_retry(ctx: RuleContext) -> Iterator[Finding]:
    for sid, atts in ctx.stages.retried.items():
        first = atts[0].duration_ms
        for a in atts[1:]:
            d = a.duration_ms
            if first and d and d >= float(ctx.param("factor")) * first and d >= float(ctx.param("min_ms")):
                yield ctx.finding(
                    f"stage {a.key}",
                    f"Stage {sid} attempt {a.attempt} took {fmt_ms(d)} vs {fmt_ms(first)} for attempt 0.",
                    evidence=[ctx.ev(f"stage:{a.key}")],
                )
                return


@rule(
    "STG007",
    "Stages waited long before their first task",
    category=Category.PERFORMANCE,
    severity=Severity.MEDIUM,
    confidence=0.65,
    description="Time between stage submission and its first task launch was long, a sign of scheduler or resource contention.",
    requires={"tasks"},
    hypothesis="scheduler-delay",
    params={"min_delay_ms": 120_000},
    remediation="Check executor availability (dynamic allocation limits, queue capacity) and FAIR scheduler pools.",
    verification="Stages start their first task within seconds.",
    groups=("stage", "performance"),
)
def scheduling_delay(ctx: RuleContext) -> Iterator[Finding]:
    slow = [
        s
        for s in ctx.model.stages
        if s.submission_ms is not None
        and s.first_launch_ms is not None
        and s.first_launch_ms - s.submission_ms >= float(ctx.param("min_delay_ms"))
    ]
    if slow:
        worst = max(slow, key=lambda s: (s.first_launch_ms or 0) - (s.submission_ms or 0))
        yield ctx.finding(
            f"stage {worst.key}",
            f"{len(slow)} stage(s) waited over {fmt_ms(float(ctx.param('min_delay_ms')))}; stage "
            f"{worst.key} waited {fmt_ms((worst.first_launch_ms or 0) - (worst.submission_ms or 0))}.",
            evidence=[
                ctx.derive(
                    f"Stage {s.key} scheduling delay.",
                    key=f"delay:{s.key}",
                    derived_from=[ctx.ev("app")],
                    time_ms=s.submission_ms,
                )
                for s in slow[:5]
            ],
        )


@rule(
    "STG008",
    "Failures spread across most partitions and executors",
    category=U,
    severity=Severity.INFO,
    confidence=0.75,
    description="Task failures hit most partitions of a stage on several executors. A partition- or host-specific cause "
    "(skewed key, bad node) is unlikely; a systematic cause (code, dependency, configuration, schema) is more likely.",
    requires={"tasks"},
    role=FindingRole.CONTRADICTS,
    contradicts=("data-skew", "skew-induced-oom", "host-level-failure", "slow-executor"),
    params={"min_share": 0.5, "min_executors": 2},
    remediation="",
    groups=("stage", "task"),
)
def widespread(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        if st.num_tasks < 4 or not st.failed_partitions:
            continue
        share = len(st.failed_partitions) / st.num_tasks
        execs = [e for e in st.failures_by_executor if e]
        if share >= float(ctx.param("min_share")) and len(execs) >= int(ctx.param("min_executors")):
            yield ctx.finding(
                f"stage {st.key}",
                f"{len(st.failed_partitions)} of {st.num_tasks} partitions of stage {st.key} failed, "
                f"on {len(execs)} executors.",
                evidence=[ctx.ev(f"stage:{st.key}")],
                components={"stage": st.key},
            )
            return


@rule(
    "STG009",
    "Jobs failed",
    category=U,
    severity=Severity.HIGH,
    confidence=0.95,
    description="Jobs ended with JobFailed. This states the impact; the causes are separate findings.",
    requires={"events"},
    hypothesis="job-failure",
    role=FindingRole.SYMPTOM,
    remediation="",
    groups=("stage",),
    priority=40,
)
def jobs_failed(ctx: RuleContext) -> Iterator[Finding]:
    jobs = ctx.model.failed_jobs
    if jobs:
        yield ctx.finding(
            "jobs",
            f"{len(jobs)} of {len(ctx.model.jobs)} job(s) failed; first: job {jobs[0].job_id} "
            f"({jobs[0].description or 'no description'}).",
            evidence=[ctx.ev(f"job:{j.job_id}") for j in jobs[:10]],
            attributes={"jobs": [j.job_id for j in jobs]},
        )


# ---------------------------------------------------------------------- tasks
@rule(
    "TASK001",
    "Burst of task retries",
    category=U,
    severity=Severity.MEDIUM,
    confidence=0.85,
    description="Many task attempts failed within a short window (a retry storm).",
    requires={"tasks"},
    hypothesis="task-retry-storm",
    role=FindingRole.SYMPTOM,
    remediation="Retry storms follow a shared cause (lost executors, a bad dependency, a data problem); see the cause findings.",
    groups=("task",),
)
def retry_storm(ctx: RuleContext) -> Iterator[Finding]:
    storms = ctx.tasks.storms
    if storms:
        s = max(storms, key=lambda x: x.failures)
        yield ctx.finding(
            "tasks",
            f"{s.failures} task attempts failed within {fmt_ms(s.end_ms - s.start_ms)} across stage(s) "
            f"{', '.join(s.stages[:5])}.",
            evidence=[
                ctx.derive(
                    "Retry storm window.",
                    key=f"storm:{s.start_ms}",
                    derived_from=[ctx.ev("app")],
                    time_ms=s.start_ms,
                    attributes={"failures": s.failures},
                )
            ],
            time_ms=s.start_ms,
        )


@rule(
    "TASK002",
    "The same partition failed on every attempt, on different executors",
    category=Category.APPLICATION_CODE,
    severity=Severity.HIGH,
    confidence=0.8,
    description="A partition failed repeatedly with the same exception on different executors. Failures that follow the data "
    "rather than the machine point at the input data or the code processing it.",
    requires={"tasks"},
    hypothesis="deterministic-task-failure",
    role=FindingRole.CONTRIBUTING,
    contradicts=("host-level-failure", "node-failure"),
    remediation="Reproduce on the failing partition's input alone; inspect the records and the code path in the stack trace.",
    verification="The partition's input processes successfully after the fix.",
    groups=("task",),
)
def deterministic(ctx: RuleContext) -> Iterator[Finding]:
    for p in ctx.tasks.repeated_partitions:
        failed = [a for a in p.attempts if a.status == "FAILED"]
        classes = Counter(a.exception_class or a.reason for a in failed)
        if (
            len(p.executors) >= 2
            and len(failed) >= 2
            and classes.most_common(1)[0][1] == len(failed)
            and failed[0].reason == "ExceptionFailure"
        ):
            yield ctx.finding(
                f"stage {p.stage_id} partition {p.index}",
                f"Partition {p.index} of stage {p.stage_id} failed {len(failed)} times on {len(p.executors)} executors with "
                f"{classes.most_common(1)[0][0]}.",
                evidence=[ctx.ev(f"task:{a.task_id}") for a in failed[:5]],
                components={"stage": str(p.stage_id)},
            )
            return


@rule(
    "TASK003",
    "Same exception on many executors",
    category=U,
    severity=Severity.INFO,
    confidence=0.7,
    description="One exception signature occurred on many executors and hosts, which argues against a single bad machine.",
    requires={"tasks", "exceptions"},
    role=FindingRole.CONTRADICTS,
    contradicts=("host-level-failure", "slow-executor"),
    params={"min_executors": 3},
    remediation="",
    groups=("task",),
)
def many_executors(ctx: RuleContext) -> Iterator[Finding]:
    for g in ctx.exceptions.sorted_groups():
        if len(g.executors) >= int(ctx.param("min_executors")) and "task" in g.sources:
            yield ctx.finding(
                "tasks",
                f"{g.root_class} occurred on {len(g.executors)} executors and {len(g.hosts)} host(s).",
                evidence=ctx.group_evidence(g, 5),
            )
            return


@rule(
    "TASK004",
    "Task failures confined to one executor",
    category=Category.INFRASTRUCTURE,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Almost all failed attempts ran on one executor while the same stages succeeded elsewhere.",
    requires={"tasks"},
    hypothesis="host-level-failure",
    params={"min_failures": 3, "min_share": 0.8},
    remediation="Inspect that executor's host (disk, memory, network) and its logs; consider excluding the node.",
    verification="Failures stop when the executor's host is excluded.",
    groups=("task", "infrastructure"),
)
def one_executor(ctx: RuleContext) -> Iterator[Finding]:
    failed = Counter(t.executor_id for t in ctx.model.task_failures if t.status == "FAILED" and t.executor_id)
    total = sum(failed.values())
    workers = {e.executor_id for e in ctx.model.worker_executors}
    if total < int(ctx.param("min_failures")) or len(workers) < 3:
        return
    ex, n = failed.most_common(1)[0]
    if n / total >= float(ctx.param("min_share")):
        yield ctx.finding(
            f"executor {ex}",
            f"{n} of {total} failed attempts ran on executor {ex}.",
            evidence=[ctx.ev(f"task:{t.task_id}") for t in ctx.model.task_failures if t.executor_id == ex][:5],
            components={"executor": ex},
        )


@rule(
    "TASK005",
    "Straggler tasks",
    category=Category.PERFORMANCE,
    severity=Severity.MEDIUM,
    confidence=0.8,
    description="A few tasks ran far longer than the median of their stage.",
    requires={"tasks"},
    hypothesis="straggler-tasks",
    role=FindingRole.SYMPTOM,
    remediation="See the skew findings for why: data skew, slow executor, external latency or GC.",
    groups=("task", "performance"),
)
def straggler(ctx: RuleContext) -> Iterator[Finding]:
    hits = [s for s in ctx.skew.stages if s.verdict != "none"]
    if hits:
        s = max(hits, key=lambda x: x.max_to_median or 0)
        yield ctx.finding(
            f"stage {s.stage.key}",
            f"In stage {s.stage.key} the slowest task took {fmt_ms(s.duration_max)}, "
            f"{s.max_to_median:.1f}x the median {fmt_ms(s.duration_median)} (verdict: {s.verdict}).",
            evidence=[
                ctx.derive(
                    f"Task duration distribution of stage {s.stage.key}.",
                    key=f"dist:{s.stage.key}",
                    derived_from=[ctx.ev("app")],
                    attributes=s.to_dict(),
                )
            ],
            components={"stage": s.stage.key},
        )


@rule(
    "TASK006",
    "Speculative copies finished tasks",
    category=Category.PERFORMANCE,
    severity=Severity.INFO,
    confidence=0.9,
    description="Speculative attempts succeeded, meaning original attempts were slow; speculation hid stragglers.",
    requires={"tasks"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("task",),
)
def speculation_won(ctx: RuleContext) -> Iterator[Finding]:
    n = sum(s.speculative_succeeded for s in ctx.model.stages)
    if n:
        yield ctx.finding("tasks", f"{n} speculative attempt(s) succeeded.", evidence=[ctx.ev("app")])


@rule(
    "TASK007",
    "Killed attempts are speculative duplicates, not failures",
    category=U,
    severity=Severity.INFO,
    confidence=0.9,
    description="Attempts killed because another attempt of the same task succeeded are not counted as failures.",
    requires={"tasks"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("task",),
)
def speculative_kills(ctx: RuleContext) -> Iterator[Finding]:
    if ctx.tasks.speculative_killed:
        yield ctx.finding(
            "tasks",
            f"{ctx.tasks.speculative_killed} killed attempt(s) were speculative duplicates.",
            evidence=[ctx.ev("app")],
        )


@rule(
    "TASK008",
    "Very large task results",
    category=Category.DRIVER,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Some tasks returned results far larger than the stage median.",
    requires={"tasks"},
    hypothesis="result-size-anomaly",
    role=FindingRole.CONTRIBUTING,
    params={"min_bytes": 100 * 1024**2, "factor": 10.0},
    remediation="Aggregate or filter before collecting; check for exploding rows in the returning stage.",
    groups=("task",),
)
def big_results(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        r = st.result_size
        if (
            r.maximum
            and r.maximum >= float(ctx.param("min_bytes"))
            and r.p50
            and r.maximum >= float(ctx.param("factor")) * r.p50
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"Largest task result in stage {st.key} was {fmt_bytes(r.maximum)} (median {fmt_bytes(r.p50)}).",
                evidence=[ctx.ev(f"stage:{st.key}") or ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "TASK009",
    "Tasks spent long deserializing",
    category=Category.PERFORMANCE,
    severity=Severity.LOW,
    confidence=0.6,
    description="Task deserialization took a large share of run time: large closures or broadcast-like data in task binaries.",
    requires={"tasks"},
    hypothesis="task-deserialization-overhead",
    params={"min_ratio": 0.2, "min_ms": 60_000},
    remediation="Broadcast large objects instead of capturing them in closures.",
    groups=("task", "performance"),
)
def deser(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        if st.run_time_ms >= float(ctx.param("min_ms")) and st.deserialize_time_ms / max(1.0, st.run_time_ms) >= float(
            ctx.param("min_ratio")
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"Stage {st.key} spent {fmt_pct(st.deserialize_time_ms / st.run_time_ms)} of task time deserializing.",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


@rule(
    "TASK010",
    "Tasks ran far from their data",
    category=Category.PERFORMANCE,
    severity=Severity.LOW,
    confidence=0.55,
    description="Most input tasks ran at locality ANY or RACK_LOCAL, reading their data over the network.",
    requires={"tasks"},
    hypothesis="poor-locality",
    params={"min_share": 0.5, "min_tasks": 50},
    remediation="On HDFS/YARN, check executor placement versus data nodes and spark.locality.wait; on object stores locality is irrelevant.",
    groups=("task", "performance"),
)
def locality(ctx: RuleContext) -> Iterator[Finding]:
    for st in ctx.model.stages:
        total = sum(st.locality.values())
        far = st.locality.get("ANY", 0) + st.locality.get("RACK_LOCAL", 0)
        if (
            total >= int(ctx.param("min_tasks"))
            and st.input_bytes > 0
            and far / total >= float(ctx.param("min_share"))
            and st.locality.get("NODE_LOCAL", 0) + st.locality.get("PROCESS_LOCAL", 0) > 0
        ):
            yield ctx.finding(
                f"stage {st.key}",
                f"{far} of {total} tasks in stage {st.key} ran at ANY/RACK_LOCAL locality.",
                evidence=[ctx.ev("app")],
                components={"stage": st.key},
            )
            return


def _reason_rule(rid: str, name: str, reason: str, hyp: str, desc: str, remediation: str, category: Category) -> Rule:
    @rule(
        rid,
        name,
        category=category,
        severity=Severity.MEDIUM,
        confidence=0.8,
        description=desc,
        requires={"tasks"},
        hypothesis=hyp,
        remediation=remediation,
        verification="No such task end reasons in the rerun.",
        groups=("task",),
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        ts = [t for t in ctx.model.task_failures if t.reason == reason]
        n = sum(s.failure_reasons.get(reason, 0) for s in ctx.model.stages) or len(ts)
        if n:
            yield ctx.finding(
                "tasks",
                f"{n} task attempt(s) ended with {reason}.",
                evidence=[ctx.ev(f"task:{t.task_id}") for t in ts[:5]] or [ctx.ev("app")],
                confirming=True,
            )

    return check


TASK011 = _reason_rule(
    "TASK011",
    "Output commits denied",
    "TaskCommitDenied",
    "task-commit-denied",
    "The output commit coordinator denied task commits, typically because another attempt of the same partition committed.",
    "Usually harmless with speculation; if writes fail, check committers and concurrent writers.",
    Category.STORAGE,
)
TASK012 = _reason_rule(
    "TASK012",
    "Task results lost",
    "TaskResultLost",
    "task-result-lost",
    "Results of finished tasks could not be fetched by the driver (executor lost before the result was read).",
    "Fix the executor loss; large results fetched from the block manager are lost with their executor.",
    Category.EXECUTOR,
)


@rule(
    "TASK013",
    "Tasks killed by cancellation",
    category=U,
    severity=Severity.INFO,
    confidence=0.9,
    description="Running tasks were killed because their stage or job was cancelled; they are consequences.",
    requires={"tasks"},
    role=FindingRole.OBSERVATION,
    remediation="",
    groups=("task",),
)
def killed_by_cancel(ctx: RuleContext) -> Iterator[Finding]:
    ts = [
        t
        for t in ctx.model.task_failures
        if t.status == "KILLED" and t.kill_reason and "cancel" in t.kill_reason.lower()
    ]
    if ts:
        yield ctx.finding(
            "tasks",
            f"{len(ts)} task attempt(s) were killed by cancellation.",
            evidence=[ctx.ev(f"task:{t.task_id}") for t in ts[:5]],
        )
