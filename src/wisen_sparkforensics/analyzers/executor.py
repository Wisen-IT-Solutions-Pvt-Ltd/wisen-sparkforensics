"""Executor failure analysis: lifecycle, removal classification, attribution and clustering.

Removal reasons are classified from Spark's own wording (``SparkListenerExecutorRemoved``
"Removed Reason", ``ExecutorLostFailure`` loss reasons), exit codes and platform events.
A specific termination cause (memory kill, preemption, eviction) is reported only when one of
those sources states it; an exit code such as 137 alone is reported as "killed (SIGKILL)" with
the possible causes listed, not as an out-of-memory kill.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel, Executor
from ..sources.platform import EXIT_CODES, PlatformEvent, exit_codes_in
from ..utils.stats import median

_REMOVAL_PATTERNS: list[tuple[str, re.Pattern[str], bool | None]] = [
    # (kind, pattern, expected?)  expected: True = planned removal, False = failure, None = ambiguous
    ("decommissioned", re.compile(r"decommission", re.I), True),
    (
        "container-memory-kill",
        re.compile(
            r"exceeding (?:physical |virtual )?memory limits|running beyond (?:physical|virtual) memory|OOMKilled", re.I
        ),
        False,
    ),
    ("heartbeat-timeout", re.compile(r"heartbeat timed out|no recent heartbeats", re.I), False),
    (
        "preempted",
        re.compile(r"preempt|spot (?:instance )?(?:termination|interruption)|Exit status: -102", re.I),
        False,
    ),
    (
        "node-lost",
        re.compile(
            r"(?:worker|node|slave) lost|lost node|Exit status: -100|NodeLost|node .*(?:not ready|unhealthy)", re.I
        ),
        False,
    ),
    ("disks-failed", re.compile(r"Exit status: -101|disks? failed|No space left on device", re.I), False),
    ("spark-oom-exit", re.compile(r"exit(?:ed with)? code:? ?52\b|exitCode:? ?52\b|exit status:? ?52\b", re.I), False),
    ("sigkill", re.compile(r"exit(?:ed with)? code:? ?137|exit status:? ?137|SIGKILL", re.I), False),
    ("sigterm", re.compile(r"exit(?:ed with)? code:? ?143|exit status:? ?143|SIGTERM", re.I), None),
    ("crashed", re.compile(r"exit(?:ed with)? code:? ?(?:134|139)|SIGSEGV|SIGABRT|hs_err", re.I), False),
    ("excluded-killed", re.compile(r"excluded|blacklisted", re.I), None),
    ("killed-by-driver", re.compile(r"Executor killed by driver|killed by (?:the )?driver", re.I), True),
    ("disassociated", re.compile(r"Remote RPC client disassociated|disassociated", re.I), None),
    ("python-worker", re.compile(r"Python worker", re.I), False),
    (
        "process-exited",
        re.compile(r"exited with (?:exit )?code|Command exited|Executor Process Lost|exit status", re.I),
        None,
    ),
    ("app-shutdown", re.compile(r"SparkContext (?:was )?shut ?down|Stale executor", re.I), True),
]


@dataclass
class RemovalClass:
    kind: str
    expected: bool | None
    basis: str  # removal-reason, loss-reason, exit-code, platform-event, timing
    exit_codes: list[int] = field(default_factory=list)
    explanation: str = ""


@dataclass
class ExecutorView:
    executor: Executor
    removal: RemovalClass | None = None
    failed_tasks: int = 0
    lost_tasks: int = 0  # tasks failed with ExecutorLostFailure naming this executor
    exit_caused_by_app: bool | None = None
    loss_reasons: list[str] = field(default_factory=list)
    platform_events: list[PlatformEvent] = field(default_factory=list)
    gc_ratio: float | None = None
    failure_rate: float | None = None
    heap_peak: float | None = None
    python_rss_peak: float | None = None

    @property
    def id(self) -> str:
        return self.executor.executor_id

    @property
    def unexpected_loss(self) -> bool:
        return self.executor.removed_ms is not None and self.removal is not None and self.removal.expected is False


@dataclass
class ExecutorAnalysis:
    views: dict[str, ExecutorView]
    dynamic_allocation: bool
    app_end_ms: int | None
    host_losses: Counter[str] = field(default_factory=Counter)
    removal_kinds: Counter[str] = field(default_factory=Counter)
    median_gc_ratio: float | None = None
    median_failure_rate: float | None = None
    first_executor_ms: int | None = None
    allocation_delays_ms: list[float] = field(default_factory=list)

    def lost(self) -> list[ExecutorView]:
        return [v for v in self.views.values() if v.executor.removed_ms is not None and not v.executor.is_driver]

    def unexpected(self) -> list[ExecutorView]:
        return [v for v in self.lost() if v.removal is not None and v.removal.expected is not True]

    def view(self, executor_id: str) -> ExecutorView | None:
        return self.views.get(executor_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "executors": len(self.views),
            "lost": len(self.lost()),
            "unexpected": len(self.unexpected()),
            "removal_kinds": dict(self.removal_kinds),
            "host_losses": dict(self.host_losses),
            "dynamic_allocation": self.dynamic_allocation,
        }


def classify_removal(
    text: str | None, *, at_ms: int | None = None, app_end_ms: int | None = None, dynamic_allocation: bool = False
) -> RemovalClass:
    reason = text or ""
    codes = exit_codes_in(reason)
    for kind, rx, expected in _REMOVAL_PATTERNS:
        if rx.search(reason):
            if kind == "killed-by-driver":
                if dynamic_allocation:
                    return RemovalClass(
                        kind, True, "removal-reason", codes, "killed by the driver; dynamic allocation is enabled"
                    )
                near_end = app_end_ms is not None and at_ms is not None and app_end_ms - at_ms < 30_000
                return RemovalClass(
                    kind,
                    True if near_end else None,
                    "removal-reason",
                    codes,
                    "killed by the driver" + (" during shutdown" if near_end else " (reason not recorded)"),
                )
            if kind == "sigkill":
                return RemovalClass(kind, False, "exit-code", codes, EXIT_CODES[137][1])
            if kind == "sigterm":
                return RemovalClass(kind, None, "exit-code", codes, EXIT_CODES[143][1])
            if kind == "spark-oom-exit":
                return RemovalClass(kind, False, "exit-code", codes, EXIT_CODES[52][1])
            return RemovalClass(kind, expected, "removal-reason", codes)
    if at_ms is not None and app_end_ms is not None and 0 <= app_end_ms - at_ms < 10_000 and not reason.strip():
        return RemovalClass("app-shutdown", True, "timing", codes, "removed while the application was stopping")
    return RemovalClass("unknown", None, "removal-reason", codes, "no recognisable reason recorded")


def analyze_executors(
    model: ExecutionModel, platform_events: list[PlatformEvent] | None = None, *, skew_tolerance_ms: int = 5000
) -> ExecutorAnalysis:
    dyn = (model.conf("spark.dynamicAllocation.enabled", "false") or "").lower() == "true"
    analysis = ExecutorAnalysis(views={}, dynamic_allocation=dyn, app_end_ms=model.app.end_ms)
    lost_by_exec: Counter[str] = Counter()
    reasons_by_exec: dict[str, list[str]] = {}
    caused_by_app: dict[str, bool] = {}
    for t in model.task_failures:
        if t.reason == "ExecutorLostFailure":
            m = re.search(r"executor (\S+?) exited|executor (\S+?)\)", t.description or "")
            exid = (m.group(1) or m.group(2)) if m else t.executor_id
            if exid:
                lost_by_exec[exid] += 1
                if t.loss_reason and len(reasons_by_exec.setdefault(exid, [])) < 5:
                    reasons_by_exec[exid].append(t.loss_reason)
                if t.exit_caused_by_app is not None:
                    caused_by_app[exid] = t.exit_caused_by_app
    events = platform_events or []
    for ex in model.executors:
        v = ExecutorView(executor=ex, failed_tasks=ex.tasks_failed, lost_tasks=lost_by_exec.get(ex.executor_id, 0))
        v.loss_reasons = reasons_by_exec.get(ex.executor_id, [])
        v.exit_caused_by_app = caused_by_app.get(ex.executor_id)
        v.gc_ratio = ex.gc_time_ms / ex.run_time_ms if ex.run_time_ms > 0 else None
        v.failure_rate = ex.tasks_failed / ex.tasks_ended if ex.tasks_ended else None
        v.heap_peak = ex.peak_metrics.get("JVMHeapMemory")
        v.python_rss_peak = ex.peak_metrics.get("ProcessTreePythonRSSMemory")
        v.platform_events = [
            e
            for e in events
            if (e.executor_id is not None and e.executor_id == ex.executor_id)
            or (
                e.host
                and ex.host
                and e.host == ex.host
                and _near(e.time_ms, ex.removed_ms, 120_000 + skew_tolerance_ms)
            )
        ]
        if ex.removed_ms is not None and not ex.is_driver:
            text = " ".join([ex.removed_reason or "", *v.loss_reasons])
            rc = classify_removal(text, at_ms=ex.removed_ms, app_end_ms=model.app.end_ms, dynamic_allocation=dyn)
            stronger = _from_platform(v.platform_events)
            if (
                stronger is not None
                and (rc.expected is not True)
                and rc.kind in ("sigkill", "unknown", "disassociated", "process-exited", "sigterm")
            ):
                rc = stronger
            v.removal = rc
            analysis.removal_kinds[rc.kind] += 1
            if rc.expected is not True and ex.host:
                analysis.host_losses[ex.host] += 1
        analysis.views[ex.executor_id] = v
        if not ex.is_driver and ex.added_ms is not None:
            if analysis.first_executor_ms is None or ex.added_ms < analysis.first_executor_ms:
                analysis.first_executor_ms = ex.added_ms
            if ex.request_ms is not None and ex.registration_ms is not None and ex.registration_ms >= ex.request_ms:
                analysis.allocation_delays_ms.append(float(ex.registration_ms - ex.request_ms))
    workers = [v for v in analysis.views.values() if not v.executor.is_driver]
    analysis.median_gc_ratio = median([v.gc_ratio for v in workers if v.gc_ratio is not None])
    analysis.median_failure_rate = median([v.failure_rate for v in workers if v.failure_rate is not None])
    return analysis


def _near(a: int | None, b: int | None, window: int) -> bool:
    return a is not None and b is not None and abs(a - b) <= window


def _from_platform(events: list[PlatformEvent]) -> RemovalClass | None:
    order = ["oom-killed", "evicted", "preempted", "node-lost", "node-not-ready", "node-shutdown", "disk-pressure"]
    for kind in order:
        hit = [e for e in events if e.kind == kind]
        if hit:
            mapped = {
                "oom-killed": "container-memory-kill",
                "evicted": "evicted",
                "node-not-ready": "node-lost",
                "node-shutdown": "node-lost",
                "disk-pressure": "evicted",
            }.get(kind, kind)
            return RemovalClass(
                mapped,
                False,
                "platform-event",
                [e.exit_code for e in hit if e.exit_code is not None],
                f"{hit[0].platform} reported {hit[0].reason}: {hit[0].message[:200]}",
            )
    return None
