"""Driver, executor and application log parsing (log4j 1/2 layouts, Spark 4 JSON logs, YARN aggregated logs).

Logs are read line by line with bounded retention: records at WARN or above, records that match a
known signal, and records with stack traces are kept (up to ``max_records``); everything else is
only counted. Timestamps in logs come from the clock of the host that wrote them; they are kept
with that clock's name so the timeline can correct for skew instead of mixing clocks blindly.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..security.redaction import DEFAULT_REDACTOR, Redactor
from ..security.safe_io import open_text_stream
from ..utils.units import parse_iso_ms

# 24/12/24 10:00:00 ERROR Executor: ...   |  2024-12-24 10:00:00,123 ERROR ...  | 2024-12-24T10:00:00.123Z ERROR ...
_TS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(?P<ts>\d{2}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:[.,]\d{1,3})?)\s+(?P<rest>.*)$"), "%y/%m/%d %H:%M:%S"),
    (
        re.compile(
            r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
        ),
        "iso",
    ),
    (
        re.compile(
            r"^\[(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]\s*(?P<rest>.*)$"
        ),
        "iso",
    ),
]
_LEVEL = re.compile(
    r"^(?:\[[^\]]*\]\s*)?(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+(?P<logger>[\w.$\[\]-]+)?:?\s?(?P<msg>.*)$"
)
_YARN_CONTAINER = re.compile(r"^Container: (?P<container>container_[\w]+) on (?P<host>\S+)")
_YARN_LOGTYPE = re.compile(r"^LogType:\s*(?P<type>\S+)")
_LEVEL_RANK = {"TRACE": 0, "DEBUG": 1, "INFO": 2, "WARN": 3, "WARNING": 3, "ERROR": 4, "FATAL": 5}


@dataclass(frozen=True)
class LogSignal:
    id: str
    pattern: re.Pattern[str]
    description: str
    category: str


def _sig(sid: str, rx: str, desc: str, cat: str) -> LogSignal:
    return LogSignal(sid, re.compile(rx, re.IGNORECASE), desc, cat)


#: Log lines that carry forensic meaning on their own.
SIGNALS: tuple[LogSignal, ...] = (
    _sig(
        "task-start",
        r"Running task (?P<task>[\d.]+) in stage (?P<stage>[\d.]+) \(TID (?P<tid>\d+)\)",
        "executor started a task (clock anchor)",
        "anchor",
    ),
    _sig(
        "task-finished",
        r"Finished task (?P<task>[\d.]+) in stage (?P<stage>[\d.]+) \(TID (?P<tid>\d+)\)",
        "task finished",
        "anchor",
    ),
    _sig(
        "lost-executor",
        r"Lost executor (?P<exec>\S+) on (?P<host>\S+?):? (?P<reason>.*)",
        "driver lost an executor",
        "executor",
    ),
    _sig(
        "no-heartbeat",
        r"Removing executor (?P<exec>\S+) with no recent heartbeats|Executor heartbeat timed out",
        "executor heartbeat missed",
        "executor",
    ),
    _sig(
        "executor-self-exit",
        r"Executor self-exiting due to|Driver .* disassociated! Shutting down",
        "executor exited because the driver went away",
        "executor",
    ),
    _sig(
        "sigterm", r"RECEIVED SIGNAL (?:TERM|15)|Received SIGTERM|SIGTERM", "process received SIGTERM", "infrastructure"
    ),
    _sig(
        "sigkill-exit",
        r"exit(?:ed with)? code:? ?137|exit status:? ?137|Exit code is 137",
        "process killed (SIGKILL, 137)",
        "infrastructure",
    ),
    _sig(
        "exit-143",
        r"exit(?:ed with)? code:? ?143|exit status:? ?143|Exit code is 143",
        "process terminated (SIGTERM, 143)",
        "infrastructure",
    ),
    _sig(
        "spark-exit-code",
        r"exit(?:ed with)? code:? ?(?P<code>5[0-6])\b|exitCode:? ?(?P<code2>5[0-6])\b",
        "Spark executor exit code 50-56",
        "executor",
    ),
    _sig(
        "oom",
        r"java\.lang\.OutOfMemoryError|OutOfMemoryError: Java heap space|GC overhead limit exceeded",
        "JVM out of memory",
        "memory",
    ),
    _sig(
        "hs-err",
        r"A fatal error has been detected by the Java Runtime Environment|hs_err_pid\d+",
        "JVM crash (hs_err)",
        "executor",
    ),
    _sig("python-fatal", r"Fatal Python error|Segmentation fault|faulthandler", "Python process crashed", "executor"),
    _sig(
        "container-memory",
        r"exceeding (?:physical|virtual) memory limits|is running beyond physical memory limits|OOMKilled",
        "container memory limit exceeded",
        "memory",
    ),
    _sig(
        "preempted",
        r"preempt|spot instance|spot interruption|instance (?:is )?being (?:reclaimed|terminated)|node is shutting down",
        "infrastructure preemption",
        "infrastructure",
    ),
    _sig("decommission", r"[Dd]ecommission", "executor decommissioning", "executor"),
    _sig(
        "dynamic-allocation-idle",
        r"has been idle for \d+ seconds|Removing executor \S+ because it has been idle",
        "dynamic allocation removed an idle executor",
        "executor",
    ),
    _sig(
        "no-resources",
        r"Initial job has not accepted any resources",
        "no executors registered with resources",
        "infrastructure",
    ),
    _sig(
        "executor-request",
        r"Requesting (?P<n>\d+) new executors? because tasks are backlogged",
        "dynamic allocation requested executors",
        "executor",
    ),
    _sig(
        "listener-dropped",
        r"Dropped (?P<n>\d+) events from (?P<queue>\w+) since",
        "listener bus dropped events",
        "driver",
    ),
    _sig("no-space", r"No space left on device", "disk full", "storage"),
    _sig(
        "gc-pause",
        r"(?:Pause (?:Young|Full|Mixed|Remark|Cleanup)|Full GC|GC pause).*?(?P<ms>\d+(?:\.\d+)?)\s*(?:ms|secs)",
        "GC pause line in stdout",
        "memory",
    ),
    _sig(
        "blacklist",
        r"(?:Excluding|Blacklisting) (?:executor|node)",
        "scheduler excluded an executor or node",
        "executor",
    ),
    _sig(
        "fetch-failure",
        r"FetchFailed|Failed to fetch block|Error occurred while fetching",
        "shuffle fetch failure",
        "shuffle",
    ),
    _sig(
        "connection",
        r"Connection (?:refused|reset by peer)|Failed to connect to|No route to host",
        "network connection failure",
        "network",
    ),
    _sig(
        "rpc-timeout", r"Futures timed out after|RpcTimeoutException|Cannot receive any reply", "RPC timeout", "network"
    ),
    _sig(
        "broadcast-large",
        r"Broadcasting large task binary with size (?P<size>[\d.]+ \w+)",
        "large task binary broadcast",
        "serialization",
    ),
    _sig("python-mismatch", r"Python in worker has different version", "Python version mismatch", "dependency"),
    _sig("sc-init-error", r"Error initializing SparkContext", "SparkContext failed to start", "driver"),
    _sig(
        "yarn-container-failed",
        r"Container (?:marked as failed|exited with a non-zero exit code|from a bad node)|"
        r"Exit status: (?P<status>-?\d+)",
        "YARN container failure",
        "infrastructure",
    ),
    _sig(
        "k8s-pod-deleted",
        r"pod (?:was )?deleted|Pod .* deleted|executor pod .* (?:failed|deleted)",
        "Kubernetes pod removed",
        "infrastructure",
    ),
    _sig(
        "throttling",
        r"SlowDown|Please reduce your request rate|TooManyRequests|429",
        "object store throttling",
        "storage",
    ),
    _sig("token-expired", r"token .*expired|ExpiredToken|GSSException", "credential expiry", "permission"),
)
SIGNALS_BY_ID = {s.id: s for s in SIGNALS}


@dataclass
class LogRecord:
    source: str
    role: str  # driver, executor:<id>, application, container:<id>, unknown
    line: int
    time_ms: int | None
    level: str
    logger: str
    message: str
    stack: str = ""
    signals: list[str] = field(default_factory=list)
    signal_groups: dict[str, dict[str, str]] = field(default_factory=dict)
    structured: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return f"{self.message}\n{self.stack}" if self.stack else self.message

    @property
    def clock(self) -> str:
        return "driver" if self.role == "driver" else f"host:{self.role}"


@dataclass
class LogSource:
    name: str
    role: str
    records: list[LogRecord] = field(default_factory=list)
    lines: int = 0
    level_counts: Counter[str] = field(default_factory=Counter)
    signal_counts: Counter[str] = field(default_factory=Counter)
    dropped: int = 0
    bytes_read: int = 0
    timestamped_lines: int = 0
    limit_reached: bool = False
    timezone_assumed: str = "UTC"
    anchors: list[tuple[int, int, str]] = field(default_factory=list)  # (TID, time_ms, "start"/"finish")

    def with_signal(self, signal_id: str) -> list[LogRecord]:
        return [r for r in self.records if signal_id in r.signals]

    @property
    def first_ms(self) -> int | None:
        ts = [r.time_ms for r in self.records if r.time_ms is not None]
        return min(ts) if ts else None

    @property
    def last_ms(self) -> int | None:
        ts = [r.time_ms for r in self.records if r.time_ms is not None]
        return max(ts) if ts else None


def role_from_name(name: str) -> str:
    lower = name.lower()
    m = re.search(r"exec(?:utor)?[-_]?(\d+)", lower)
    if m:
        return f"executor:{m.group(1)}"
    m = re.search(r"container_\w+?_(\d{6})(?:\D|$)", lower)
    if m:
        return "driver" if m.group(1) == "000001" else f"container:{m.group(1)}"
    if "driver" in lower:
        return "driver"
    return "application"


def _parse_ts(text: str, kind: str, tz: timezone) -> int | None:
    if kind == "iso":
        return parse_iso_ms(text.replace(",", "."))
    try:
        frac = ""
        base = text
        if "," in text or "." in text[17:]:
            base, frac = re.split(r"[.,]", text, maxsplit=1)
        dt = datetime.strptime(base, kind).replace(tzinfo=tz)
        return int(dt.timestamp() * 1000) + (int(frac.ljust(3, "0")[:3]) if frac else 0)
    except ValueError:
        return None


class LogParser:
    def __init__(
        self,
        *,
        redactor: Redactor | None = None,
        max_records: int = 20000,
        max_bytes: int = 4 * 1024**3,
        max_stack_chars: int = 20000,
        min_level: str = "WARN",
        tz: timezone = timezone.utc,
    ) -> None:
        self.redactor = redactor or DEFAULT_REDACTOR
        self.max_records = max_records
        self.max_bytes = max_bytes
        self.max_stack = max_stack_chars
        self.min_rank = _LEVEL_RANK.get(min_level.upper(), 3)
        self.tz = tz

    def parse_file(self, path: str | Path, *, role: str | None = None, name: str | None = None) -> list[LogSource]:
        p = Path(path)
        with open_text_stream(p) as fh:
            return self.parse_lines(fh, name=name or p.name, role=role)

    def parse_text(self, text: str, *, name: str = "text", role: str | None = None) -> list[LogSource]:
        return self.parse_lines(text.splitlines(keepends=True), name=name, role=role)

    def parse_lines(self, lines: Iterable[str], *, name: str, role: str | None = None) -> list[LogSource]:
        """Returns one source per YARN container section, otherwise a single source."""
        sources: list[LogSource] = []
        src = LogSource(name=name, role=role or role_from_name(name))
        sources.append(src)
        cur: LogRecord | None = None
        keep_cur = False
        total = 0
        for lineno, raw in enumerate(lines, 1):
            total += len(raw)
            if total > self.max_bytes:
                src.limit_reached = True
                break
            line = raw.rstrip("\r\n")
            ym = _YARN_CONTAINER.match(line)
            if ym:
                self._finish(src, cur, keep_cur)
                cur, keep_cur = None, False
                cname = ym.group("container")
                src = LogSource(name=f"{name}:{cname}", role=role_from_name(cname))
                sources.append(src)
                continue
            if _YARN_LOGTYPE.match(line) or line.startswith(
                ("LogLastModifiedTime:", "LogLength:", "Log Contents:", "End of LogType:")
            ):
                continue
            src.lines += 1
            src.bytes_read += len(raw)
            rec = self._record(line, src, lineno)
            if rec is None:
                if cur is not None and len(cur.stack) < self.max_stack:
                    cur.stack = (cur.stack + "\n" + line) if cur.stack else line
                    if not keep_cur and (
                        "\tat " in line or "Caused by:" in line or "Traceback" in line or "Error" in line
                    ):
                        keep_cur = True
                continue
            self._finish(src, cur, keep_cur)
            cur = rec
            keep_cur = _LEVEL_RANK.get(rec.level, 2) >= self.min_rank or bool(rec.signals)
        self._finish(src, cur, keep_cur)
        return [s for s in sources if s.lines or s is sources[0]]

    def _finish(self, src: LogSource, rec: LogRecord | None, keep: bool) -> None:
        if rec is None:
            return
        if rec.stack:
            rec.stack = self.redactor.redact_text(rec.stack[: self.max_stack])
            self._signals(rec, rec.stack)
        anchor_ids = {"task-start", "task-finished"}
        if rec.signals and set(rec.signals) <= anchor_ids and _LEVEL_RANK.get(rec.level, 2) < self.min_rank:
            for sid in rec.signals:
                tid = rec.signal_groups.get(sid, {}).get("tid")
                if tid is not None and rec.time_ms is not None and len(src.anchors) < 2000:
                    src.anchors.append((int(tid), rec.time_ms, "start" if sid == "task-start" else "finish"))
                src.signal_counts[sid] += 1
            return
        if not keep and not rec.signals:
            return
        for sid in rec.signals:
            src.signal_counts[sid] += 1
        if len(src.records) < self.max_records:
            src.records.append(rec)
        else:
            src.dropped += 1
            src.limit_reached = True

    def _record(self, line: str, src: LogSource, lineno: int) -> LogRecord | None:
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            rec = self._json_record(stripped, src, lineno)
            if rec is not None:
                return rec
        for rx, kind in _TS_PATTERNS:
            m = rx.match(line)
            if not m:
                continue
            ts = _parse_ts(m.group("ts"), kind, self.tz)
            rest = m.group("rest")
            lm = _LEVEL.match(rest)
            level = (lm.group("level") if lm else "INFO").upper()
            level = "WARN" if level == "WARNING" else level
            logger = (lm.group("logger") or "") if lm else ""
            msg = (lm.group("msg") if lm else rest)[:4000]
            src.level_counts[level] += 1
            src.timestamped_lines += 1
            rec = LogRecord(src.name, src.role, lineno, ts, level, logger[:120], self.redactor.redact_text(msg))
            self._signals(rec, msg)
            return rec
        return None

    def _json_record(self, text: str, src: LogSource, lineno: int) -> LogRecord | None:
        """Spark 4 structured logging (spark.log.structuredLogging.enabled) and generic JSON logs."""
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        ts = obj.get("ts") or obj.get("timestamp") or obj.get("@timestamp") or obj.get("time")
        level = str(obj.get("level") or obj.get("severity") or "INFO").upper()
        msg = str(obj.get("msg") or obj.get("message") or "")[:4000]
        stack = ""
        exc = obj.get("exception")
        if isinstance(exc, dict):
            frames = exc.get("stacktrace") or []
            parts = [f"{exc.get('class', '')}: {exc.get('msg', '')}"]
            for f in frames[:200] if isinstance(frames, list) else []:
                if isinstance(f, dict):
                    parts.append(
                        f"\tat {f.get('class', '?')}.{f.get('method', '?')}({f.get('file', '?')}:{f.get('line', -1)})"
                    )
            stack = "\n".join(parts)
        time_ms = parse_iso_ms(str(ts)) if isinstance(ts, str) else (int(ts) if isinstance(ts, int | float) else None)
        src.level_counts[level] += 1
        if time_ms is not None:
            src.timestamped_lines += 1
        context = obj.get("context") if isinstance(obj.get("context"), dict) else {}
        rec = LogRecord(
            src.name,
            src.role,
            lineno,
            time_ms,
            "WARN" if level == "WARNING" else level,
            str(obj.get("logger", ""))[:120],
            self.redactor.redact_text(msg),
            stack=stack,
            structured=self.redactor.redact_any(dict((context or {}).items())),
        )
        self._signals(rec, msg + "\n" + stack)
        return rec

    @staticmethod
    def _signals(rec: LogRecord, text: str) -> None:
        for sig in SIGNALS:
            if sig.id in rec.signals:
                continue
            m = sig.pattern.search(text)
            if m:
                rec.signals.append(sig.id)
                groups = {k: v for k, v in m.groupdict().items() if v is not None}
                if groups:
                    rec.signal_groups[sig.id] = groups


def iter_signal_records(sources: Iterable[LogSource], signal_id: str) -> Iterator[LogRecord]:
    for s in sources:
        yield from s.with_signal(signal_id)
