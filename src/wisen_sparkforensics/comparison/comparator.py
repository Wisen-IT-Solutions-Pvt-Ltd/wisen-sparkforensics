"""Historical execution comparison: baseline vs candidate, ranked by incident relevance.

Runs are compared only when their workload fingerprints match, unless the caller explicitly
allows it; comparing unrelated applications produces differences that mean nothing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import ForensicsConfig
from ..drift.config import compare_configs
from ..exceptions import EvidenceSourceError
from ..models.execution import ExecutionModel
from ..security.redaction import Redactor
from ..security.safe_io import read_text_limited
from ..utils.units import fmt_bytes, fmt_ms
from .summary import RunSummary, summarize

_METRICS: list[tuple[str, str, float, float]] = [
    # attribute, unit, relative threshold, relevance weight
    ("duration_ms", "ms", 0.25, 1.0),
    ("failed_jobs", "count", 0.0, 1.0),
    ("failed_stages", "count", 0.0, 0.9),
    ("failed_tasks", "count", 0.5, 0.8),
    ("stage_retries", "count", 0.0, 0.8),
    ("lost_executors", "count", 0.0, 0.9),
    ("executors", "count", 0.25, 0.5),
    ("input_bytes", "bytes", 0.3, 0.7),
    ("output_bytes", "bytes", 0.3, 0.4),
    ("shuffle_read_bytes", "bytes", 0.3, 0.6),
    ("shuffle_write_bytes", "bytes", 0.3, 0.6),
    ("spill_bytes", "bytes", 0.5, 0.6),
    ("gc_ms", "ms", 0.5, 0.6),
    ("run_ms", "ms", 0.3, 0.5),
    ("max_heap_peak", "bytes", 0.25, 0.6),
    ("tasks", "count", 0.3, 0.4),
]


@dataclass
class Change:
    area: str  # metric, configuration, plan, exceptions, dependencies, stage
    name: str
    baseline: Any
    candidate: Any
    relative: float | None
    relevance: float  # 0..1, ranking weight
    description: str

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ComparisonResult:
    baseline: RunSummary
    candidate: RunSummary
    workload_match: bool
    changes: list[Change] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def significant(self) -> list[Change]:
        return [c for c in self.changes if c.relevance >= 0.4]

    def show_significant_changes(self, *, console: Any = None, limit: int = 25) -> str:
        from ..reporting.console import print_comparison

        return print_comparison(self, console=console, limit=limit)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "wisen-sparkforensics/comparison",
            "baseline": {
                "application_id": self.baseline.application_id,
                "label": self.baseline.label,
                "status": self.baseline.status,
            },
            "candidate": {
                "application_id": self.candidate.application_id,
                "label": self.candidate.label,
                "status": self.candidate.status,
            },
            "workload_match": self.workload_match,
            "warnings": self.warnings,
            "changes": [c.to_dict() for c in self.changes],
        }


def _fmt(v: Any, unit: str) -> str:
    if v is None:
        return "n/a"
    if unit == "bytes":
        return fmt_bytes(v)
    if unit == "ms":
        return fmt_ms(v)
    return str(v)


class ExecutionComparator:
    def __init__(self, config: ForensicsConfig | None = None) -> None:
        self.config = config or ForensicsConfig()

    def compare(
        self,
        baseline: str | Path | RunSummary | ExecutionModel,
        candidate: str | Path | RunSummary | ExecutionModel,
        *,
        allow_different_workloads: bool = False,
    ) -> ComparisonResult:
        red = Redactor.from_settings(self.config.redaction)
        b = _as_summary(baseline, self.config, red, "baseline")
        c = _as_summary(candidate, self.config, red, "candidate")
        return self.compare_summaries(b, c, allow_different_workloads=allow_different_workloads)

    def compare_summaries(
        self, b: RunSummary, c: RunSummary, *, allow_different_workloads: bool = False
    ) -> ComparisonResult:
        match = b.workload_fingerprint == c.workload_fingerprint
        res = ComparisonResult(b, c, match)
        if not match:
            res.warnings.append(
                f"workload fingerprints differ ({b.workload_fingerprint} vs {c.workload_fingerprint}): the runs may be "
                "different applications or code versions"
            )
            if not allow_different_workloads:
                res.warnings.append("metric differences are reported but should not be read as regressions")
        if b.status != c.status:
            res.changes.append(
                Change("metric", "status", b.status, c.status, None, 1.0, f"status changed: {b.status} -> {c.status}")
            )
        for attr, unit, thr, weight in _METRICS:
            va, vb = getattr(b, attr), getattr(c, attr)
            if (va is None and vb is None) or va == vb:
                continue
            rel = (vb - va) / va if va not in (None, 0) and vb is not None else None
            if rel is not None and abs(rel) < thr:
                continue
            if va in (None, 0) and thr > 0 and vb is not None and vb < 1:
                continue
            relevance = weight * (min(1.0, abs(rel)) if rel is not None else 1.0)
            if not match:
                relevance *= 0.5
            res.changes.append(
                Change(
                    "metric",
                    attr,
                    va,
                    vb,
                    rel,
                    round(relevance, 3),
                    f"{attr}: {_fmt(va, unit)} -> {_fmt(vb, unit)}" + (f" ({rel:+.0%})" if rel is not None else ""),
                )
            )
        drift = compare_configs(b.settings, c.settings)
        for ch in drift.changed:
            rel = {"high": 0.7, "medium": 0.4, "low": 0.1}[ch.relevance]
            res.changes.append(
                Change(
                    "configuration",
                    ch.key,
                    ch.before,
                    ch.after,
                    None,
                    rel,
                    f"{ch.key}: {ch.before} -> {ch.after} ({ch.area})",
                )
            )
        for k, v in drift.removed.items():
            res.changes.append(Change("configuration", k, v, None, None, 0.3, f"{k} no longer set (was {v})"))
        new_fx = sorted(set(c.exception_fingerprints) - set(b.exception_fingerprints))
        if new_fx:
            res.changes.append(
                Change(
                    "exceptions",
                    "new exception fingerprints",
                    len(b.exception_fingerprints),
                    new_fx[:10],
                    None,
                    0.9,
                    f"{len(new_fx)} exception signature(s) not seen in the baseline",
                )
            )
        new_plans = sorted(set(c.plan_fingerprints) - set(b.plan_fingerprints))
        if new_plans and b.plan_fingerprints:
            res.changes.append(
                Change(
                    "plan",
                    "plan fingerprints",
                    len(b.plan_fingerprints),
                    len(c.plan_fingerprints),
                    None,
                    0.5,
                    f"{len(new_plans)} SQL plan shape(s) not in the baseline (code or optimizer decisions changed)",
                )
            )
        if b.spark_version != c.spark_version:
            res.changes.append(
                Change(
                    "dependencies",
                    "spark_version",
                    b.spark_version,
                    c.spark_version,
                    None,
                    0.8,
                    f"Spark {b.spark_version} -> {c.spark_version}",
                )
            )
        if b.java_version != c.java_version and b.java_version and c.java_version:
            res.changes.append(
                Change(
                    "dependencies",
                    "java_version",
                    b.java_version,
                    c.java_version,
                    None,
                    0.6,
                    f"Java {b.java_version} -> {c.java_version}",
                )
            )
        added_j, removed_j = sorted(set(c.jars) - set(b.jars)), sorted(set(b.jars) - set(c.jars))
        if b.jars and (added_j or removed_j):
            res.changes.append(
                Change(
                    "dependencies",
                    "jars",
                    removed_j[:10],
                    added_j[:10],
                    None,
                    0.6,
                    f"{len(added_j)} jar(s) added, {len(removed_j)} removed",
                )
            )
        pk = {k for k in set(b.packages) | set(c.packages) if b.packages.get(k) != c.packages.get(k)}
        if pk and b.packages:
            res.changes.append(
                Change(
                    "dependencies",
                    "python packages",
                    {k: b.packages.get(k) for k in sorted(pk)[:20]},
                    {k: c.packages.get(k) for k in sorted(pk)[:20]},
                    None,
                    0.6,
                    f"{len(pk)} Python package(s) changed",
                )
            )
        for sig, cs in c.stage_summaries.items():
            bs = b.stage_summaries.get(sig)
            if bs is None or not bs.duration_ms:
                continue
            rel = (cs.duration_ms - bs.duration_ms) / bs.duration_ms
            if abs(rel) >= 0.5 and abs(cs.duration_ms - bs.duration_ms) >= 30_000:
                res.changes.append(
                    Change(
                        "stage",
                        sig,
                        bs.duration_ms,
                        cs.duration_ms,
                        rel,
                        round(0.6 * min(1.0, abs(rel)), 3),
                        f"stage '{sig}': {fmt_ms(bs.duration_ms)} -> {fmt_ms(cs.duration_ms)} ({rel:+.0%})",
                    )
                )
        res.changes.sort(key=lambda x: -x.relevance)
        return res


def _as_summary(
    x: str | Path | RunSummary | ExecutionModel, config: ForensicsConfig, red: Redactor, label: str
) -> RunSummary:
    if isinstance(x, RunSummary):
        return x
    if isinstance(x, ExecutionModel):
        return summarize(x, label=label)
    s, _ = load_run(x, config, redactor=red, label=label)
    return s


def load_run(
    path: str | Path, config: ForensicsConfig | None = None, *, redactor: Redactor | None = None, label: str = ""
) -> tuple[RunSummary, ExecutionModel | None]:
    """A run summary from a run-summary JSON, an incident JSON, a bundle or an event log."""
    cfg = config or ForensicsConfig()
    p = Path(path)
    if not p.exists():
        raise EvidenceSourceError(f"{p} not found")
    if p.suffix == ".sparkforensics":
        from ..evidence.bundle import read_bundle

        inc = read_bundle(p, config=cfg).incident
        if inc.execution is None:
            raise EvidenceSourceError(f"{p}: bundle has no execution model to compare")
        return summarize(inc.execution, label=label or p.stem), inc.execution
    if p.suffix == ".json":
        try:
            doc = json.loads(read_text_limited(p, cfg.limits.max_json_bytes))
        except json.JSONDecodeError:
            doc = None  # JSON Lines: an event log saved with a .json suffix
        if isinstance(doc, dict) and doc.get("kind") == "wisen-sparkforensics/run-summary":
            return RunSummary.model_validate(doc), None
        if isinstance(doc, dict) and "investigation_id" in doc:
            from ..models.incident import Incident

            inc = Incident.model_validate(doc)
            if inc.execution is None:
                raise EvidenceSourceError(f"{p}: incident has no execution model to compare")
            fx = [str(m["fingerprint"]) for m in inc.signature_matches if m.get("fingerprint")]
            return summarize(inc.execution, label=label or p.stem, exception_fingerprints=fx), inc.execution
    from ..eventlogs import load_event_logs

    models = load_event_logs(p, cfg, redactor=redactor)
    if not models:
        raise EvidenceSourceError(f"no application found in {p}")
    return summarize(models[0], label=label or p.stem), models[0]
