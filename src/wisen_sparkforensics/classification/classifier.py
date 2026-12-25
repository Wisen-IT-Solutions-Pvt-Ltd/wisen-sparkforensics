"""Hierarchical, explainable incident classification.

The primary category is the category of the top-ranked root-cause hypothesis; secondary
categories come from the other confirmed/probable/possible hypotheses and contributing factors.
Severity is driven by observed impact (failed jobs, terminated streams, lost executors), not by
how alarming a finding sounds. Organizations can map hypotheses or rules to their own categories.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..models.common import CATEGORY_LABELS, Category, HypothesisStatus, Severity
from ..models.execution import ExecutionModel
from ..models.findings import Classification, Finding, RootCauseHypothesis
from ..utils.units import fmt_ms

_CANCELLED = re.compile(r"cancel|SparkContext was shut down|killed via the Web UI", re.IGNORECASE)


@dataclass
class CustomCategory:
    """Organization-specific category: matched by hypothesis key, rule id or built-in category."""

    name: str
    label: str
    parent: str | None = None
    hypotheses: set[str] = field(default_factory=set)
    rules: set[str] = field(default_factory=set)
    categories: set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any]) -> CustomCategory:
        return cls(
            name=name,
            label=str(d.get("label", name)),
            parent=d.get("parent"),
            hypotheses=set(d.get("hypotheses", [])),
            rules=set(d.get("rules", [])),
            categories=set(d.get("categories", [])),
        )

    def matches(self, h: RootCauseHypothesis, findings: dict[str, Finding]) -> bool:
        if h.key in self.hypotheses or h.category.value in self.categories:
            return True
        return any(findings[f].rule_id in self.rules for f in h.supporting_findings if f in findings)


class IncidentClassifier:
    def __init__(self, custom: dict[str, dict[str, Any]] | None = None) -> None:
        self.custom = [CustomCategory.from_dict(k, v) for k, v in (custom or {}).items()]

    def classify(
        self,
        model: ExecutionModel,
        hypotheses: list[RootCauseHypothesis],
        findings: list[Finding],
        *,
        recurrence: dict[str, Any] | None = None,
    ) -> Classification:
        fmap = {f.id: f for f in findings}
        roots = [
            h
            for h in hypotheses
            if h.status in (HypothesisStatus.CONFIRMED, HypothesisStatus.PROBABLE, HypothesisStatus.POSSIBLE)
        ]
        contrib = [h for h in hypotheses if h.status is HypothesisStatus.CONTRIBUTING]
        expl: list[str] = []
        if roots:
            top = roots[0]
            primary = top.category.value
            expl.append(
                f"primary category from the top hypothesis {top.key} ({top.status.value}, {top.confidence:.2f})"
            )
            path = [primary, f"{primary}/{top.key}"]
            conf = top.confidence
        else:
            primary = Category.UNKNOWN.value
            path = [primary]
            conf = 0.0
            expl.append("no hypothesis reached 'possible': category unknown")
        secondary = []
        for h in roots[1:] + contrib:
            if h.category.value != primary and h.category.value not in secondary:
                secondary.append(h.category.value)
        label = CATEGORY_LABELS.get(Category(primary), primary) if primary in Category._value2member_map_ else primary
        for cc in self.custom:
            if roots and cc.matches(roots[0], fmap):
                path = [cc.parent or primary, cc.name] if cc.parent else [*path, cc.name]
                label = cc.label
                expl.append(f"organization category {cc.name} matched the top hypothesis")
                break
        impact = self.impact(model)
        sev = self.severity(impact, findings)
        expl.append(f"severity {sev.value} from impact: {impact['summary']}")
        comps = sorted({c for h in roots[:3] for c in h.affected_components})[:30]
        return Classification(
            primary=primary,
            primary_label=label,
            secondary=secondary[:6],
            path=path,
            severity=sev,
            confidence=round(conf, 3),
            affected_components=comps,
            impact=impact,
            impact_summary=impact["summary"],
            recurrence=recurrence or {},
            explanation=expl,
        )

    @staticmethod
    def impact(model: ExecutionModel) -> dict[str, Any]:
        cancelled = [j for j in model.failed_jobs if _CANCELLED.search(j.failure or "")]
        failed_jobs = len(model.failed_jobs) - len(cancelled)
        failed_stages = len(model.failed_stages)
        failed_attempts = sum(s.failed for s in model.stages)
        wasted = sum(s.failed_task_time_ms for s in model.stages)
        lost = len(
            [e for e in model.removed_executors if e.removed_reason and "decommission" not in e.removed_reason.lower()]
        )
        streams = [q for q in model.streaming if q.exception]
        last = model.jobs[-1] if model.jobs else None
        app_failed = bool(failed_jobs) and last is not None and last.result == "FAILED" and last not in cancelled
        parts = []
        if failed_jobs:
            parts.append(f"{failed_jobs}/{len(model.jobs)} jobs failed")
        if cancelled:
            parts.append(f"{len(cancelled)} job(s) cancelled")
        if streams:
            parts.append(f"{len(streams)} streaming query(ies) stopped")
        if lost:
            parts.append(f"{lost} executor(s) lost")
        if failed_attempts:
            parts.append(f"{failed_attempts} failed task attempts ({fmt_ms(wasted)} of task time wasted)")
        if not model.app.ended and (model.jobs or model.stages):
            parts.append("no clean application end recorded")
        return {
            "failed_jobs": failed_jobs,
            "cancelled_jobs": len(cancelled),
            "total_jobs": len(model.jobs),
            "failed_stages": failed_stages,
            "failed_task_attempts": failed_attempts,
            "wasted_task_time_ms": wasted,
            "lost_executors": lost,
            "terminated_streams": len(streams),
            "application_failed": app_failed,
            "summary": "; ".join(parts) or "no failure impact observed",
        }

    @staticmethod
    def severity(impact: dict[str, Any], findings: list[Finding]) -> Severity:
        if impact["terminated_streams"] or impact["application_failed"]:
            return Severity.CRITICAL
        if impact["failed_jobs"]:
            return Severity.HIGH
        if impact["lost_executors"] or impact["failed_task_attempts"]:
            return Severity.MEDIUM
        if any(f.severity.rank >= Severity.MEDIUM.rank for f in findings):
            return Severity.LOW
        return Severity.INFO
