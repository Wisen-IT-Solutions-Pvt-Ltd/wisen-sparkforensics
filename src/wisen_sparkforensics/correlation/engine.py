"""Multi-source incident correlation with explicit relationship strength.

Relationships are typed by how they were established:

* ``identifier`` - the same executor/task/stage/query id on both records (strong);
* ``fingerprint`` - the same exception fingerprint (strong for "same failure", says nothing about cause);
* ``host-time`` - same host and close in time (medium);
* ``temporal`` - close in time only (weak; never treated as causal);
* ``dependency`` - a known Spark dependency (stage parent, shuffle source executor) (strong).

Every relationship records the evidence on both ends, its strength and its limitations.
Times from different clocks are compared after subtracting the estimated clock offset, and the
configured skew tolerance is added to every window.
"""

from __future__ import annotations

import itertools
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import networkx as nx
import numpy as np

from ..models.evidence import Evidence
from ..models.execution import ExecutionModel
from ..sources.logs import LogSource


@dataclass
class ClockOffset:
    clock: str
    offset_ms: float  # source time minus driver time (median)
    spread_ms: float  # median absolute deviation of the samples
    samples: int


def estimate_clock_offsets(
    model: ExecutionModel, logs: Iterable[LogSource], *, min_samples: int = 3
) -> dict[str, ClockOffset]:
    """Offset of each executor log's clock from the driver's, from task-start anchors.

    The event log records task launch times on the driver; executor logs record "Running task
    ... (TID n)" on the executor's clock slightly later (task deserialization, RPC). The median
    difference estimates the offset plus that small delay, so the estimate is an upper bound
    of the skew; its spread is reported with it.
    """
    launches: dict[int, int] = {}
    for st in model.stages:
        for slow in st.slowest:
            if slow.launch_ms is not None:
                launches[slow.task_id] = slow.launch_ms
    for t in model.task_failures:
        if t.launch_ms is not None:
            launches[t.task_id] = t.launch_ms
    out: dict[str, ClockOffset] = {}
    for src in logs:
        diffs = [ts - launches[tid] for tid, ts, kind in src.anchors if kind == "start" and tid in launches]
        if len(diffs) < min_samples:
            continue
        arr = np.asarray(diffs, dtype=float)
        med = float(np.median(arr))
        clock = "driver" if src.role == "driver" else f"host:{src.role}"
        out[clock] = ClockOffset(clock, med, float(np.median(np.abs(arr - med))), len(diffs))
    return out


@dataclass
class Relationship:
    source: str  # evidence id
    target: str
    kind: str  # identifier, fingerprint, host-time, temporal, dependency
    strength: float  # 0..1
    description: str
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class CorrelationResult:
    relationships: list[Relationship]
    graph: Any  # networkx.Graph
    clock_offsets: dict[str, ClockOffset]
    clusters: list[list[str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "relationships": [r.to_dict() for r in self.relationships[:5000]],
            "clock_offsets": {k: v.__dict__ for k, v in self.clock_offsets.items()},
            "clusters": self.clusters[:200],
        }


_ID_KEYS = ("executor", "task", "stage", "job", "query", "sql")
_STRENGTH = {"identifier": 0.9, "dependency": 0.85, "fingerprint": 0.8, "host-time": 0.55, "temporal": 0.25}


class CorrelationEngine:
    def __init__(
        self,
        *,
        window_ms: int = 60_000,
        skew_tolerance_ms: int = 5000,
        max_relationships: int = 20000,
        clock_offsets: dict[str, ClockOffset] | None = None,
    ) -> None:
        self.window_ms = window_ms
        self.tolerance = skew_tolerance_ms
        self.max = max_relationships
        self.offsets = clock_offsets or {}

    def _time(self, ev: Evidence) -> float | None:
        if ev.event_time_ms is None:
            return None
        off = self.offsets.get(ev.clock)
        return ev.event_time_ms - off.offset_ms if off else float(ev.event_time_ms)

    def correlate(self, evidence: list[Evidence], *, links: Iterable[tuple[str, str, str]] = ()) -> CorrelationResult:
        rels: list[Relationship] = []
        seen: set[tuple[str, str, str]] = set()

        def add(a: Evidence, b: Evidence, kind: str, desc: str, limits: list[str]) -> None:
            if a.id == b.id or len(rels) >= self.max:
                return
            key = (min(a.id, b.id), max(a.id, b.id), kind)
            if key in seen:
                return
            seen.add(key)
            rels.append(Relationship(a.id, b.id, kind, _STRENGTH[kind], desc, limits))

        by_comp: dict[tuple[str, str], list[Evidence]] = defaultdict(list)
        for ev in evidence:
            for k in _ID_KEYS:
                v = ev.components.get(k)
                if v:
                    by_comp[(k, v)].append(ev)
        for (k, v), evs in by_comp.items():
            if len(evs) > 200:
                evs = evs[:200]
            for i, a in enumerate(evs):
                for b in evs[i + 1 :]:
                    if a.source_type != b.source_type or a.category != b.category:
                        lim = [] if a.clock == b.clock else [f"different clocks ({a.clock}, {b.clock})"]
                        add(a, b, "identifier", f"same {k} {v}", lim)
        by_fp: dict[str, list[Evidence]] = defaultdict(list)
        for ev in evidence:
            fp = ev.attributes.get("fingerprint")
            if isinstance(fp, str):
                by_fp[fp].append(ev)
        for fp, evs in by_fp.items():
            for a, b in itertools.pairwise(evs):
                add(
                    a,
                    b,
                    "fingerprint",
                    f"same exception fingerprint {fp}",
                    ["same failure, not necessarily the same cause"],
                )
        timed = sorted(((t, ev) for ev in evidence if (t := self._time(ev)) is not None), key=lambda x: (x[0], x[1].id))
        win = self.window_ms + self.tolerance
        for i, (ta, a) in enumerate(timed):
            for tb, b in timed[i + 1 :]:
                if tb - ta > win:
                    break
                if a.source_type == b.source_type and a.clock == b.clock:
                    continue
                ha, hb = a.components.get("host"), b.components.get("host")
                if ha and hb and ha == hb:
                    add(
                        a,
                        b,
                        "host-time",
                        f"same host {ha}, {abs(tb - ta) / 1000:.1f} s apart",
                        ["timing and placement only; not proof of causation"],
                    )
                elif (
                    self.window_ms >= abs(tb - ta)
                    and a.category != b.category
                    and (a.reliability.weight + b.reliability.weight) > 1.4
                ):
                    add(
                        a,
                        b,
                        "temporal",
                        f"{abs(tb - ta) / 1000:.1f} s apart",
                        ["temporal proximity only; correlation is not causation"],
                    )
        by_id = {e.id: e for e in evidence}
        for src_id, dst_id, rel in links:
            ea, eb = by_id.get(src_id), by_id.get(dst_id)
            if ea is not None and eb is not None:
                add(ea, eb, "dependency", rel, [])
        g = nx.Graph()
        for r in rels:
            g.add_edge(r.source, r.target, kind=r.kind, strength=r.strength)
        strong = nx.Graph([(r.source, r.target) for r in rels if r.strength >= 0.5])
        clusters = sorted((sorted(c) for c in nx.connected_components(strong)), key=len, reverse=True)
        return CorrelationResult(rels, g, self.offsets, clusters)
