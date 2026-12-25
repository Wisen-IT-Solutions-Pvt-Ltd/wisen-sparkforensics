"""JVM garbage-collection log parsing.

Compatibility (see docs/guides/gc.md for the full matrix):

=====================  =============================  ======================================
JDK                    Format                         Collectors recognised
=====================  =============================  ======================================
8                      ``-XX:+PrintGCDetails``        Parallel, Serial, CMS, G1
                       (with or without date stamps)
11, 17, 21             Unified logging ``-Xlog:gc*``  G1, Parallel, Serial, ZGC, Shenandoah
=====================  =============================  ======================================

Uptime-only logs have no wall-clock time; their events stay on the JVM-uptime clock and are
placed on the timeline only when the JVM start time is known. Lines that do not match are
counted, never guessed.
"""

from __future__ import annotations

import heapq
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..security.safe_io import open_text_stream
from ..utils.units import parse_iso_ms

_UNIT = {"K": 1024, "M": 1024**2, "G": 1024**3, "B": 1, "T": 1024**4}

# [2024-12-24T10:00:00.123+0000][12.345s][info][gc] GC(5) Pause Young (Normal) (G1 Evacuation Pause) 512M->128M(2048M) 12.345ms
_UL_PREFIX = re.compile(r"^(?P<tags>(?:\[[^\]]*\])+)\s*(?P<body>.*)$")
_UL_PAUSE = re.compile(
    r"GC\((?P<id>\d+)\)\s+(?P<what>Pause (?:Young|Full|Mixed|Remark|Cleanup|Init Mark|Final Mark|Degenerated GC|Mark Start|Mark End|Relocate Start)[^\d]*?)"
    r"(?:\((?P<cause>[^)]*)\)\s*)*(?:(?P<before>\d+(?:\.\d+)?)(?P<bu>[KMGT])->(?P<after>\d+(?:\.\d+)?)(?P<au>[KMGT])\((?P<total>\d+(?:\.\d+)?)(?P<tu>[KMGT])\)\s*)?"
    r"(?P<ms>\d+(?:\.\d+)?)ms"
)
_UL_ZGC = re.compile(
    r"GC\((?P<id>\d+)\)\s+Garbage Collection \((?P<cause>[^)]*)\)\s+(?P<before>\d+)(?P<bu>[KMGT])\(\d+%\)->(?P<after>\d+)(?P<au>[KMGT])\(\d+%\)"
)
_UL_STALL = re.compile(r"Allocation Stall \((?P<thread>[^)]*)\)\s+(?P<ms>\d+(?:\.\d+)?)ms")
_UL_COLLECTOR = re.compile(
    r"Using (?P<name>G1|Parallel|Serial|The Z Garbage Collector|Shenandoah|Concurrent Mark Sweep|ZGC)"
)
# JDK 8: 2024-12-24T10:00:00.123+0000: 12.345: [GC (Allocation Failure) [PSYoungGen: 524800K->87035K(611840K)] 524800K->87043K(2010112K), 0.0573190 secs]
_J8_HEAD = re.compile(
    r"^(?:(?P<date>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{4}):\s*)?(?:(?P<uptime>\d+\.\d+):\s*)?\[(?P<kind>Full GC|GC)\s*(?P<rest>.*)$"
)
_J8_HEAP = re.compile(r"(?P<before>\d+)(?P<bu>[KMG])->(?P<after>\d+)(?P<au>[KMG])\((?P<total>\d+)(?P<tu>[KMG])\)")
_J8_G1HEAP = re.compile(
    r"Heap: (?P<before>[\d.]+)(?P<bu>[KMGB])\([\d.]+[KMGB]\)->(?P<after>[\d.]+)(?P<au>[KMGB])\((?P<total>[\d.]+)(?P<tu>[KMGB])\)"
)
_J8_SECS = re.compile(r"(?P<secs>\d+\.\d+) secs\]")
_J8_REAL = re.compile(r"real=(?P<secs>\d+\.\d+) secs")
_CAUSE = re.compile(r"^\((?P<cause>[^)]*)\)")


@dataclass
class GCEvent:
    gc_id: int | None
    time_ms: int | None  # wall clock (if the log has date stamps)
    uptime_s: float | None
    collector: str
    kind: str  # young, mixed, full, remark, cleanup, concurrent, stall
    cause: str
    pause_ms: float
    before_bytes: float | None = None
    after_bytes: float | None = None
    total_bytes: float | None = None
    flags: list[str] = field(default_factory=list)

    @property
    def reclaimed_fraction(self) -> float | None:
        if not self.before_bytes or self.after_bytes is None:
            return None
        return max(0.0, (self.before_bytes - self.after_bytes) / self.before_bytes)

    @property
    def occupancy_after(self) -> float | None:
        if not self.total_bytes or self.after_bytes is None:
            return None
        return self.after_bytes / self.total_bytes


@dataclass
class GCLog:
    name: str
    format: str = "unknown"  # unified, jdk8, unknown
    collector: str = "unknown"
    lines: int = 0
    unmatched_lines: int = 0
    events: int = 0
    pauses: int = 0
    full_gcs: int = 0
    total_pause_ms: float = 0.0
    first_uptime_s: float | None = None
    last_uptime_s: float | None = None
    first_ms: int | None = None
    last_ms: int | None = None
    flags: dict[str, int] = field(default_factory=dict)
    longest: list[GCEvent] = field(default_factory=list)  # top-N pauses
    full_events: list[GCEvent] = field(default_factory=list)  # bounded
    sequence: list[GCEvent] = field(default_factory=list)  # bounded tail of all pauses, in order
    pause_sample: list[float] = field(default_factory=list)
    allocated_bytes: float = 0.0
    max_heap_bytes: float | None = None

    @property
    def window_s(self) -> float | None:
        if self.first_ms is not None and self.last_ms is not None and self.last_ms > self.first_ms:
            return (self.last_ms - self.first_ms) / 1000
        if (
            self.first_uptime_s is not None
            and self.last_uptime_s is not None
            and self.last_uptime_s > self.first_uptime_s
        ):
            return self.last_uptime_s - self.first_uptime_s
        return None

    @property
    def gc_time_fraction(self) -> float | None:
        w = self.window_s
        return (self.total_pause_ms / 1000) / w if w else None


def _bytes(v: str | None, unit: str | None) -> float | None:
    if v is None:
        return None
    return float(v) * _UNIT.get((unit or "B").upper(), 1)


class GCLogParser:
    def __init__(self, *, top_n: int = 50, max_full: int = 5000, tail: int = 20000, sample: int = 5000) -> None:
        self.top_n = top_n
        self.max_full = max_full
        self.tail = tail
        self.sample_cap = sample

    def parse_file(self, path: str | Path) -> GCLog:
        p = Path(path)
        with open_text_stream(p) as fh:
            return self.parse_lines(fh, name=p.name)

    def parse_text(self, text: str, name: str = "gc.log") -> GCLog:
        return self.parse_lines(text.splitlines(), name=name)

    def parse_lines(self, lines: Iterable[str], *, name: str) -> GCLog:
        log = GCLog(name=name)
        heap: list[tuple[float, int, GCEvent]] = []
        seq = 0
        prev_after: float | None = None
        import random

        rng = random.Random(7)
        for raw in lines:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            log.lines += 1
            ev = self._unified(line, log) if line.startswith("[") else self._jdk8(line, log)
            if ev is None:
                cm = _UL_COLLECTOR.search(line)
                if cm:
                    log.collector = _collector_name(cm.group("name"))
                elif not line.startswith("["):
                    log.unmatched_lines += 1
                continue
            log.events += 1
            if ev.uptime_s is not None:
                log.first_uptime_s = ev.uptime_s if log.first_uptime_s is None else min(log.first_uptime_s, ev.uptime_s)
                log.last_uptime_s = ev.uptime_s if log.last_uptime_s is None else max(log.last_uptime_s, ev.uptime_s)
            if ev.time_ms is not None:
                log.first_ms = ev.time_ms if log.first_ms is None else min(log.first_ms, ev.time_ms)
                log.last_ms = ev.time_ms if log.last_ms is None else max(log.last_ms, ev.time_ms)
            for f in ev.flags:
                log.flags[f] = log.flags.get(f, 0) + 1
            if ev.total_bytes:
                log.max_heap_bytes = max(log.max_heap_bytes or 0, ev.total_bytes)
            if ev.before_bytes is not None:
                if prev_after is not None and ev.before_bytes > prev_after:
                    log.allocated_bytes += ev.before_bytes - prev_after
                prev_after = ev.after_bytes
            if ev.pause_ms <= 0:
                continue
            log.pauses += 1
            log.total_pause_ms += ev.pause_ms
            if ev.kind == "full":
                log.full_gcs += 1
                if len(log.full_events) < self.max_full:
                    log.full_events.append(ev)
            seq += 1
            item = (ev.pause_ms, seq, ev)
            if len(heap) < self.top_n:
                heapq.heappush(heap, item)
            elif ev.pause_ms > heap[0][0]:
                heapq.heapreplace(heap, item)
            log.sequence.append(ev)
            if len(log.sequence) > self.tail:
                log.sequence.pop(0)
            if len(log.pause_sample) < self.sample_cap:
                log.pause_sample.append(ev.pause_ms)
            else:
                j = rng.randrange(log.pauses)
                if j < self.sample_cap:
                    log.pause_sample[j] = ev.pause_ms
        log.longest = [e for _, _, e in sorted(heap, key=lambda x: -x[0])]
        if log.format == "unknown" and log.events:
            log.format = "jdk8"
        return log

    def _unified(self, line: str, log: GCLog) -> GCEvent | None:
        m = _UL_PREFIX.match(line)
        if not m:
            return None
        tags = re.findall(r"\[([^\]]*)\]", m.group("tags"))
        body = m.group("body")
        time_ms = None
        uptime = None
        for t in tags:
            if re.match(r"^\d{4}-\d{2}-\d{2}T", t):
                time_ms = parse_iso_ms(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", t))
            elif re.match(r"^\d+(?:\.\d+)?s$", t):
                uptime = float(t[:-1])
            elif re.match(r"^\d+ms$", t):
                uptime = float(t[:-2]) / 1000
        log.format = "unified"
        flags = []
        low = body.lower()
        if "to-space exhausted" in low:
            flags.append("to-space-exhausted")
        if "evacuation failure" in low:
            flags.append("evacuation-failure")
        if "humongous" in low:
            flags.append("humongous")
        if "concurrent mode failure" in low or "degenerated gc" in low:
            flags.append("concurrent-failure")
        if "metadata gc threshold" in low:
            flags.append("metaspace-threshold")
        pm = _UL_PAUSE.search(body)
        if pm:
            what = pm.group("what").lower()
            kind = (
                "full"
                if "full" in what or "degenerated" in what
                else (
                    "mixed"
                    if "mixed" in what
                    else "remark"
                    if "remark" in what
                    else "cleanup"
                    if "cleanup" in what
                    else "young"
                )
            )
            causes = re.findall(r"\(([^)]*)\)", body[pm.start("what") : pm.end()])
            return GCEvent(
                gc_id=int(pm.group("id")),
                time_ms=time_ms,
                uptime_s=uptime,
                collector=log.collector if log.collector != "unknown" else _guess_collector(body),
                kind=kind,
                cause=", ".join(c for c in causes if not re.match(r"^(?:[\d.]+[KMGT]?)$", c))[:120],
                pause_ms=float(pm.group("ms")),
                before_bytes=_bytes(pm.group("before"), pm.group("bu")),
                after_bytes=_bytes(pm.group("after"), pm.group("au")),
                total_bytes=_bytes(pm.group("total"), pm.group("tu")),
                flags=flags,
            )
        zm = _UL_ZGC.search(body)
        if zm:
            return GCEvent(
                gc_id=int(zm.group("id")),
                time_ms=time_ms,
                uptime_s=uptime,
                collector="ZGC",
                kind="concurrent",
                cause=zm.group("cause"),
                pause_ms=0.0,
                before_bytes=_bytes(zm.group("before"), zm.group("bu")),
                after_bytes=_bytes(zm.group("after"), zm.group("au")),
                flags=flags + (["allocation-stall"] if "stall" in zm.group("cause").lower() else []),
            )
        sm = _UL_STALL.search(body)
        if sm:
            return GCEvent(
                None,
                time_ms,
                uptime,
                "ZGC",
                "stall",
                "Allocation Stall",
                float(sm.group("ms")),
                flags=[*flags, "allocation-stall"],
            )
        if flags:
            return GCEvent(None, time_ms, uptime, log.collector, "concurrent", "", 0.0, flags=flags)
        return None

    def _jdk8(self, line: str, log: GCLog) -> GCEvent | None:
        m = _J8_HEAD.match(line.strip())
        if not m:
            low = line.lower()
            if "concurrent mode failure" in low:
                return GCEvent(
                    None, None, None, "CMS", "concurrent", "concurrent mode failure", 0.0, flags=["concurrent-failure"]
                )
            if "to-space exhausted" in low:
                return GCEvent(
                    None, None, None, "G1", "concurrent", "to-space exhausted", 0.0, flags=["to-space-exhausted"]
                )
            return None
        rest = m.group("rest")
        time_ms = parse_iso_ms(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", m.group("date"))) if m.group("date") else None
        uptime = float(m.group("uptime")) if m.group("uptime") else None
        cause_m = _CAUSE.match(rest.strip())
        cause = cause_m.group("cause") if cause_m else ""
        if rest.lstrip().startswith("pause"):  # G1: [GC pause (G1 Evacuation Pause) (young), 0.0123 secs]
            causes = re.findall(r"\(([^)]*)\)", rest)
            cause = causes[0] if causes else ""
            kind = "mixed" if "mixed" in rest else ("full" if m.group("kind") == "Full GC" else "young")
            collector = "G1"
        else:
            kind = "full" if m.group("kind") == "Full GC" else "young"
            collector = (
                "Parallel"
                if "PSYoungGen" in rest
                else "Serial"
                if "DefNew" in rest
                else ("CMS" if "ParNew" in rest or "CMS" in rest else ("G1" if "G1" in rest else log.collector))
            )
        heaps = _J8_HEAP.findall(rest)
        g1 = _J8_G1HEAP.search(rest)
        before = after = total = None
        if g1:
            before, after, total = (
                _bytes(g1.group("before"), g1.group("bu")),
                _bytes(g1.group("after"), g1.group("au")),
                _bytes(g1.group("total"), g1.group("tu")),
            )
        elif heaps:
            b, bu, a, au, t, tu = (
                heaps[1]
                if len(heaps) > 1 and kind != "full"
                else heaps[-1]
                if kind != "full"
                else (heaps[-2] if len(heaps) >= 3 else heaps[-1])
            )
            before, after, total = _bytes(b, bu), _bytes(a, au), _bytes(t, tu)
        secs = _J8_REAL.search(rest) or _J8_SECS.search(rest)
        pause = float(secs.group("secs")) * 1000 if secs else 0.0
        log.format = "jdk8"
        if log.collector == "unknown" and collector != "unknown":
            log.collector = collector
        flags = ["concurrent-failure"] if "concurrent mode failure" in rest else []
        if "to-space exhausted" in rest:
            flags.append("to-space-exhausted")
        return GCEvent(None, time_ms, uptime, collector, kind, cause, pause, before, after, total, flags)


def _collector_name(text: str) -> str:
    t = text.lower()
    if "z garbage" in t or t == "zgc":
        return "ZGC"
    if "concurrent mark sweep" in t:
        return "CMS"
    return text


def _guess_collector(body: str) -> str:
    if "G1" in body:
        return "G1"
    if "Shenandoah" in body or "Init Mark" in body:
        return "Shenandoah"
    return "unknown"
