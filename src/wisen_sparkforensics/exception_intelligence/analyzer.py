"""Exception classification, fingerprinting, grouping and per-exception analysis."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from ..models.common import Category, Severity
from ..models.execution import ExecutionModel, TaskAttempt
from ..security.redaction import DEFAULT_REDACTOR, Redactor
from .catalog import BY_ID, CATALOG, CATALOG_VERSION, FailureKind, _class_matches, _error_class_matches
from .parser import ParsedException, StackFrame, from_python_exception, parse_stack_trace

FINGERPRINT_VERSION = "fx1"

_NORMALIZERS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I), "<uuid>"),
    (re.compile(r"\b(?:application|app|local|spark-application)[-_][\w-]+"), "<app>"),
    (re.compile(r"(?i)\b(?:file|hdfs|s3a?|gs|abfss?|wasbs?|dbfs)://\S+"), "<path>"),
    (re.compile(r"(?<![\w.])/(?:[\w.@-]+/)+[\w.@-]*"), "<path>"),
    (re.compile(r"\b[A-Za-z]:\\\S+"), "<path>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b[\w-]+(?:\.[\w-]+)+:\d{2,5}\b"), "<host:port>"),
    (re.compile(r"0x[0-9a-fA-F]+"), "<hex>"),
    (re.compile(r"'[^']{0,200}'|\"[^\"]{0,200}\"|`[^`]{0,200}`"), "<q>"),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def normalize_message(message: str, limit: int = 240) -> str:
    text = message.split("\n", 1)[0][:1000]
    for pattern, repl in _NORMALIZERS:
        text = pattern.sub(repl, text)
    return text.strip()[:limit]


@dataclass(frozen=True)
class KindMatch:
    kind: str
    basis: str  # error-class, exception-class, message
    depth: int  # position in the cause chain (0 = outermost), -1 for free text
    class_name: str = ""
    fk: FailureKind | None = field(default=None, compare=False, repr=False)

    @property
    def strength(self) -> float:
        return {"error-class": 1.0, "exception-class": 0.85, "message": 0.7}.get(self.basis, 0.5)

    @property
    def info(self) -> FailureKind:
        return self.fk if self.fk is not None else BY_ID[self.kind]


def classify(
    parsed: ParsedException | None, extra_text: str = "", *, extra_kinds: Sequence[FailureKind] = ()
) -> list[KindMatch]:
    """Failure kinds present in an exception chain (and optional free text such as a loss reason).

    ``extra_kinds`` adds kinds from plugins or organization catalogs to the built-in catalog.
    """
    matches: dict[str, KindMatch] = {}
    catalog = (*CATALOG, *extra_kinds) if extra_kinds else CATALOG
    excs = parsed.all_exceptions() if parsed is not None else []
    for depth, exc in enumerate(excs):
        for kind in catalog:
            m = _match(kind, exc, depth)
            if m is not None:
                prev = matches.get(kind.id)
                if prev is None or (m.strength, m.depth) > (prev.strength, prev.depth):
                    matches[kind.id] = m
    if extra_text:
        for kind in catalog:
            rx = kind.regex()
            if rx is None or kind.require_both or kind.message_requires_class or kind.id in matches:
                continue
            if rx.search(extra_text):
                matches[kind.id] = KindMatch(kind.id, "message", -1, fk=kind)
    specific = [m for m in matches.values() if not m.info.generic]
    if specific:
        matches = {k: m for k, m in matches.items() if not m.info.generic or _generic_kept(k, specific)}
    return sorted(matches.values(), key=lambda m: (-m.strength, -m.depth, m.kind))


def _generic_kept(kind_id: str, specific: list[KindMatch]) -> bool:
    # a generic Python error is kept when the specific match is about a different layer
    if kind_id == "user-python-error":
        return not any(
            m.info.category in (Category.DATA_QUALITY, Category.DEPENDENCY, Category.SERIALIZATION) for m in specific
        )
    if kind_id == "executor-lost":
        return not any(
            m.kind in ("container-memory-kill", "executor-heartbeat-timeout", "python-worker-crash") for m in specific
        )
    return False


def _match(kind: FailureKind, exc: ParsedException, depth: int) -> KindMatch | None:
    if kind.error_classes and exc.error_class and _error_class_matches(kind.error_classes, exc.error_class):
        return KindMatch(kind.id, "error-class", depth, exc.class_name, kind)
    cls_ok = bool(kind.exception_classes) and _class_matches(kind.exception_classes, exc.class_name)
    rx = kind.regex()
    text = f"{exc.class_name}: {exc.message}"
    msg_ok = rx is not None and bool(rx.search(text))
    if kind.require_both:
        return KindMatch(kind.id, "exception-class", depth, exc.class_name, kind) if cls_ok and msg_ok else None
    if cls_ok:
        return KindMatch(kind.id, "exception-class", depth, exc.class_name, kind)
    if msg_ok:
        if kind.message_requires_class and not _class_matches(kind.message_requires_class, exc.class_name):
            return None
        return KindMatch(kind.id, "message", depth, exc.class_name, kind)
    return None


def relevant_frame(parsed: ParsedException) -> StackFrame | None:
    """The frame most useful to a developer: the deepest user-code frame, else the first non-JDK frame."""
    for exc in reversed(parsed.chain()):
        user = [f for f in exc.frames if f.user_code]
        if user:
            return user[-1] if exc.language == "python" else user[0]
    for exc in reversed(parsed.chain()):
        for f in exc.frames:
            if not f.module.startswith(("java.", "jdk.", "sun.", "scala.")):
                return f
    return None


def fingerprint(parsed: ParsedException, kinds: Iterable[KindMatch] = ()) -> str:
    """Stable signature: root-cause class, error class, normalized message and top relevant frames.

    Line numbers, ids, paths, hosts and literal values are removed, so the same failure on other
    tasks, executors or days gives the same fingerprint, while unrelated failures do not.
    """
    root = parsed.root_cause
    frames = [f for f in root.frames if f.user_code][:3] or [
        f for f in root.frames if not f.module.startswith(("java.", "jdk.", "sun."))
    ][:3]
    parts = [
        root.class_name.rsplit(".", 1)[-1],
        root.error_class or "",
        normalize_message(root.message),
        ",".join(f.normalized() for f in frames),
        ",".join(sorted({k.kind for k in kinds})),
    ]
    digest = hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]
    return f"{FINGERPRINT_VERSION}:{digest}"


def severity_for(kinds: list[KindMatch], *, failed_job: bool = False) -> Severity:
    if kinds:
        sev = Severity.max(*(k.info.severity for k in kinds))
    else:
        sev = Severity.MEDIUM
    if failed_job and sev.rank < Severity.HIGH.rank:
        sev = Severity.HIGH
    return sev


def category_for(kinds: list[KindMatch]) -> Category:
    if not kinds:
        return Category.UNKNOWN
    return kinds[0].info.category


# ---------------------------------------------------------------------- per-exception analysis
@dataclass
class ExceptionAnalysisResult:
    parsed: ParsedException | None
    kinds: list[KindMatch]
    fingerprint: str | None
    category: Category
    severity: Severity
    relevant_frame: StackFrame | None
    user_code_involved: bool
    context: dict[str, Any] = field(default_factory=dict)
    raw_text: str = ""

    @property
    def cause_chain(self) -> list[ParsedException]:
        return self.parsed.chain() if self.parsed else []

    @property
    def root_cause(self) -> ParsedException | None:
        return self.parsed.root_cause if self.parsed else None

    @property
    def recommendations(self) -> list[dict[str, str]]:
        out = []
        for k in self.kinds:
            info = k.info
            out.append({"kind": info.id, "title": info.title, "basis": k.basis, "recommendation": info.remediation})
        return out

    def show_cause_chain(self, *, console: Any = None) -> str:
        from ..reporting.console import print_cause_chain

        return print_cause_chain(self, console=console)

    def show_recommendations(self, *, console: Any = None) -> str:
        from ..reporting.console import print_exception_recommendations

        return print_exception_recommendations(self, console=console)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "category": self.category.value,
            "severity": self.severity.value,
            "kinds": [{"kind": k.kind, "basis": k.basis, "depth": k.depth, "class": k.class_name} for k in self.kinds],
            "cause_chain": [
                {
                    "class": e.class_name,
                    "message": e.message[:500],
                    "error_class": e.error_class,
                    "sql_state": e.sql_state,
                }
                for e in self.cause_chain
            ],
            "relevant_frame": self.relevant_frame.to_dict() if self.relevant_frame else None,
            "user_code_involved": self.user_code_involved,
            "recommendations": self.recommendations,
            "context": self.context,
            "catalog_version": CATALOG_VERSION,
        }


class ExceptionAnalyzer:
    """Analyze one exception: a live Python exception, a stack-trace string or a parsed exception."""

    def __init__(self, redactor: Redactor | None = None) -> None:
        self.redactor = redactor or DEFAULT_REDACTOR

    def analyze(
        self,
        exception: BaseException | str | ParsedException | None = None,
        *,
        text: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> ExceptionAnalysisResult:
        raw = ""
        parsed: ParsedException | None
        if isinstance(exception, ParsedException):
            parsed = exception
        elif isinstance(exception, BaseException):
            parsed = from_python_exception(exception)
        else:
            raw = self.redactor.redact_text(text if text is not None else (exception or ""))
            parsed = parse_stack_trace(raw)
        if parsed is not None:
            for e in parsed.all_exceptions():
                e.message = self.redactor.redact_text(e.message)
        kinds = classify(parsed, raw if parsed is None else "")
        if parsed is None and raw.strip():
            # free text without a recognisable exception (e.g. a container loss reason)
            parsed = ParsedException(language="text", class_name="text", message=raw.strip().split("\n", 1)[0][:2000])
        fp = fingerprint(parsed, kinds) if parsed is not None else None
        frame = relevant_frame(parsed) if parsed is not None else None
        return ExceptionAnalysisResult(
            parsed=parsed,
            kinds=kinds,
            fingerprint=fp,
            category=category_for(kinds),
            severity=severity_for(kinds),
            relevant_frame=frame,
            user_code_involved=bool(parsed and parsed.user_frames()),
            context=dict(context or {}),
            raw_text=raw[:20000],
        )


# ---------------------------------------------------------------------- model-wide grouping
@dataclass
class ExceptionOccurrence:
    source: str  # task, job, stage, sql, streaming, log:<name>
    scope: str  # executor, driver
    time_ms: int | None
    task_id: int | None = None
    stage: str | None = None
    partition: int | None = None
    attempt: int | None = None
    executor_id: str | None = None
    host: str | None = None
    evidence_id: str | None = None


@dataclass
class ExceptionGroup:
    fingerprint: str
    representative: ParsedException
    kinds: list[KindMatch]
    category: Category
    severity: Severity
    occurrences: list[ExceptionOccurrence] = field(default_factory=list)
    count: int = 0
    executors: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    stages: set[str] = field(default_factory=set)
    partitions: Counter[tuple[str, int]] = field(default_factory=Counter)
    sources: set[str] = field(default_factory=set)
    first_ms: int | None = None
    last_ms: int | None = None
    relevant_frame: StackFrame | None = None
    user_code: bool = False
    message: str = ""

    @property
    def root_class(self) -> str:
        return self.representative.root_cause.class_name

    @property
    def kind_ids(self) -> list[str]:
        return [k.kind for k in self.kinds]

    def has_kind(self, *kind_ids: str) -> bool:
        return any(k.kind in kind_ids for k in self.kinds)

    def best_basis(self, *kind_ids: str) -> str | None:
        found = [k for k in self.kinds if k.kind in kind_ids]
        return max(found, key=lambda k: k.strength).basis if found else None

    @property
    def task_occurrences(self) -> int:
        return sum(1 for o in self.occurrences if o.source == "task")

    @property
    def partition_attempt_max(self) -> int:
        return max(self.partitions.values(), default=0)

    @property
    def distinct_partitions(self) -> int:
        return len(self.partitions)

    @property
    def scopes(self) -> set[str]:
        return {o.scope for o in self.occurrences}

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "root_class": self.root_class,
            "message": self.message[:500],
            "error_class": self.representative.root_cause.error_class,
            "kinds": self.kind_ids,
            "category": self.category.value,
            "severity": self.severity.value,
            "count": self.count,
            "executors": sorted(self.executors)[:50],
            "hosts": len(self.hosts),
            "stages": sorted(self.stages)[:50],
            "distinct_partitions": self.distinct_partitions,
            "max_attempts_per_partition": self.partition_attempt_max,
            "sources": sorted(self.sources),
            "first_ms": self.first_ms,
            "last_ms": self.last_ms,
            "user_code": self.user_code,
            "relevant_frame": self.relevant_frame.to_dict() if self.relevant_frame else None,
        }


class ExceptionIndex:
    """Groups every exception found in an execution model (and added logs) by fingerprint."""

    def __init__(self, max_occurrences_per_group: int = 200, *, extra_kinds: Sequence[FailureKind] = ()) -> None:
        self.extra_kinds = tuple(extra_kinds)
        self.groups: dict[str, ExceptionGroup] = {}
        self.max_occurrences = max_occurrences_per_group
        self._parse_cache: dict[str, tuple[ParsedException | None, list[KindMatch]]] = {}

    def add_text(
        self, text: str, occ: ExceptionOccurrence, *, fallback_class: str | None = None
    ) -> ExceptionGroup | None:
        if not text and not fallback_class:
            return None
        key = text[:4000]
        cached = self._parse_cache.get(key)
        if cached is None:
            parsed = parse_stack_trace(text)
            if parsed is None and fallback_class:
                parsed = ParsedException(
                    language="java", class_name=fallback_class, message=text.split("\n", 1)[0][:2000]
                )
            kinds = classify(parsed, text, extra_kinds=self.extra_kinds)
            cached = (parsed, kinds)
            if len(self._parse_cache) < 5000:
                self._parse_cache[key] = cached
        parsed, kinds = cached
        if parsed is None:
            return None
        return self.add(parsed, kinds, occ)

    def add(self, parsed: ParsedException, kinds: list[KindMatch], occ: ExceptionOccurrence) -> ExceptionGroup:
        fp = fingerprint(parsed, kinds)
        g = self.groups.get(fp)
        if g is None:
            g = self.groups[fp] = ExceptionGroup(
                fingerprint=fp,
                representative=parsed,
                kinds=kinds,
                category=category_for(kinds),
                severity=severity_for(kinds),
                relevant_frame=relevant_frame(parsed),
                user_code=bool(parsed.user_frames()),
                message=parsed.root_cause.message,
            )
        g.count += 1
        if len(g.occurrences) < self.max_occurrences:
            g.occurrences.append(occ)
        g.sources.add(occ.source)
        if occ.executor_id:
            g.executors.add(occ.executor_id)
        if occ.host:
            g.hosts.add(occ.host)
        if occ.stage:
            g.stages.add(occ.stage)
            if occ.partition is not None:
                g.partitions[(occ.stage.split(".")[0], occ.partition)] += 1
        if occ.time_ms is not None:
            g.first_ms = occ.time_ms if g.first_ms is None else min(g.first_ms, occ.time_ms)
            g.last_ms = occ.time_ms if g.last_ms is None else max(g.last_ms, occ.time_ms)
        return g

    def add_model(self, model: ExecutionModel, evidence_ids: dict[str, str] | None = None) -> None:
        ev = evidence_ids or {}
        for t in model.task_failures:
            if t.status != "FAILED":
                continue
            self.add_task(t, ev.get(f"task:{t.task_id}"))
        for j in model.failed_jobs:
            if j.failure:
                self.add_text(
                    j.failure,
                    ExceptionOccurrence("job", "driver", j.completion_ms, evidence_id=ev.get(f"job:{j.job_id}")),
                    fallback_class="org.apache.spark.SparkException",
                )
        for s in model.failed_stages:
            if s.failure_reason:
                self.add_text(
                    s.failure_reason,
                    ExceptionOccurrence(
                        "stage", "driver", s.completion_ms, stage=s.key, evidence_id=ev.get(f"stage:{s.key}")
                    ),
                    fallback_class="org.apache.spark.SparkException",
                )
        for q in model.sql:
            if q.error_message:
                self.add_text(
                    q.error_message,
                    ExceptionOccurrence("sql", "driver", q.end_ms, evidence_id=ev.get(f"sql:{q.execution_id}")),
                    fallback_class="org.apache.spark.SparkException",
                )
        for sq in model.streaming:
            if sq.exception:
                self.add_text(
                    sq.exception,
                    ExceptionOccurrence(
                        "streaming", "driver", sq.terminated_ms, evidence_id=ev.get(f"stream:{sq.query_id}")
                    ),
                    fallback_class="org.apache.spark.sql.streaming.StreamingQueryException",
                )
        for ex in model.removed_executors:
            if ex.removed_reason:
                self.add_text(
                    ex.removed_reason,
                    ExceptionOccurrence(
                        "executor-removed",
                        "executor",
                        ex.removed_ms,
                        executor_id=ex.executor_id,
                        host=ex.host,
                        evidence_id=ev.get(f"executor:{ex.executor_id}"),
                    ),
                    fallback_class="ExecutorRemoved",
                )

    def add_task(self, t: TaskAttempt, evidence_id: str | None = None) -> ExceptionGroup | None:
        text = t.stack_trace or t.description or ""
        fallback = t.exception_class or t.reason
        if t.reason == "ExecutorLostFailure":
            text = t.loss_reason or t.description or "ExecutorLostFailure"
            fallback = "ExecutorLostFailure"
        elif t.reason == "FetchFailed":
            fallback = "org.apache.spark.shuffle.FetchFailedException"
            text = t.description or "FetchFailed"
        elif t.reason in ("TaskResultLost", "TaskCommitDenied", "UnknownReason"):
            fallback = t.reason
        occ = ExceptionOccurrence(
            "task",
            "executor",  # task code runs on an executor (in local mode the executor id is "driver")
            t.finish_ms,
            task_id=t.task_id,
            stage=f"{t.stage_id}.{t.stage_attempt}",
            partition=t.index,
            attempt=t.attempt,
            executor_id=t.executor_id,
            host=t.host,
            evidence_id=evidence_id,
        )
        if t.reason == "ExecutorLostFailure":
            parsed = ParsedException(
                language="java", class_name="ExecutorLostFailure", message=text.split("\n", 1)[0][:2000]
            )
            return self.add(parsed, classify(parsed, text, extra_kinds=self.extra_kinds), occ)
        if t.reason == "FetchFailed":
            parsed = ParsedException(language="java", class_name=fallback, message=text.split("\n", 1)[0][:2000])
            kinds = classify(parsed, text, extra_kinds=self.extra_kinds)
            return self.add(parsed, kinds, occ)
        return self.add_text(text, occ, fallback_class=fallback)

    # ------------------------------------------------------------------ queries
    def sorted_groups(self) -> list[ExceptionGroup]:
        return sorted(self.groups.values(), key=lambda g: (-g.severity.rank, -g.count, g.first_ms or 0))

    def with_kind(self, *kind_ids: str) -> list[ExceptionGroup]:
        return [g for g in self.sorted_groups() if g.has_kind(*kind_ids)]

    def kinds_present(self) -> set[str]:
        return {k for g in self.groups.values() for k in g.kind_ids}
