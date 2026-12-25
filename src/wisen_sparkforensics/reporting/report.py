"""Forensic report model: the 20 sections every export format renders."""

from __future__ import annotations

from typing import Any

from ..models.common import FindingRole, HypothesisStatus, Severity
from ..models.incident import Incident
from ..remediation.engine import RemediationEngine
from ..utils.units import fmt_ms, fmt_time

SECTIONS = (
    ("executive-summary", "Executive summary"),
    ("incident", "Incident description"),
    ("scope", "Investigation scope"),
    ("environment", "Application environment"),
    ("classification", "Incident classification"),
    ("timeline", "Execution timeline"),
    ("components", "Affected components"),
    ("symptoms", "Observed symptoms"),
    ("hypotheses", "Root cause hypotheses"),
    ("supporting", "Supporting evidence"),
    ("contradictory", "Contradictory evidence"),
    ("contributing", "Contributing factors"),
    ("history", "Historical comparisons"),
    ("remediation", "Recommended remediation"),
    ("verification", "Verification procedures"),
    ("prevention", "Prevention recommendations"),
    ("coverage", "Evidence coverage"),
    ("limitations", "Investigation limitations"),
    ("provenance", "Evidence provenance"),
    ("appendix", "Technical appendix"),
)


def executive_summary(inc: Incident) -> str:
    top = inc.top_hypothesis
    c = inc.classification
    if inc.status.value == "no-incident":
        return f"No failure was observed for {inc.application_name or inc.application_id}. {c.impact_summary}."
    if top is None:
        return (
            f"The investigation of {inc.application_name or inc.application_id} is inconclusive: {c.impact_summary}. "
            "No root cause is supported by enough evidence; see the limitations and the evidence collected."
        )
    alt = len([h for h in inc.root_causes if h.id != top.id])
    return (
        f"{c.impact_summary.capitalize()}. The most likely root cause is '{top.title}' ({top.status.value}, "
        f"confidence {top.confidence:.0%}), supported by {len(top.supporting_evidence)} evidence record(s)"
        + (f" with {len(top.contradictory_evidence)} against" if top.contradictory_evidence else "")
        + (f"; {alt} alternative hypothesis(es) remain open" if alt else "")
        + ". Recommendations below are not guaranteed to resolve the incident; verify each one."
    )


def build_report(inc: Incident, *, max_evidence: int = 200, max_timeline: int = 400) -> dict[str, Any]:
    ev = inc.evidence_by_id()
    roots = inc.root_causes
    symptoms = [h for h in inc.hypotheses if h.status is HypothesisStatus.SYMPTOM]
    contributing = [h for h in inc.hypotheses if h.status is HypothesisStatus.CONTRIBUTING] + [
        h for h in inc.hypotheses if h.status is HypothesisStatus.INSUFFICIENT
    ]
    cited = list(dict.fromkeys(e for h in roots for e in h.supporting_evidence))
    against = list(dict.fromkeys(e for h in roots for e in h.contradictory_evidence))
    tl = [
        e
        for e in inc.timeline.events
        if e.severity.rank >= Severity.MEDIUM.rank or e.kind in ("application-start", "application-end", "job")
    ]

    def ev_row(eid: str) -> dict[str, Any] | None:
        e = ev.get(eid)
        if e is None:
            return None
        return {
            "id": e.id,
            "origin": e.origin.value,
            "source": e.source_type.value,
            "location": e.source_location,
            "time": fmt_time(e.event_time_ms) if e.event_time_ms else "",
            "time_quality": e.time_quality.value,
            "clock": e.clock,
            "category": e.category,
            "summary": e.summary,
            "reliability": e.reliability.value,
            "hash": e.integrity_hash,
            "derived_from": e.derived_from,
        }

    return {
        "meta": {
            "title": inc.title,
            "incident_id": inc.id,
            "investigation_id": inc.investigation_id,
            "status": inc.status.value,
            "created": inc.created_at.isoformat(),
            "tool_version": inc.tool_version,
            "schema_version": inc.schema_version,
            "redacted": inc.redacted,
            "signature": inc.failure_signature,
        },
        "executive-summary": executive_summary(inc),
        "incident": {
            "application": inc.application_name,
            "application_id": inc.application_id,
            "spark_version": inc.spark_version,
            "impact": inc.classification.impact,
            "title": inc.title,
        },
        "scope": {"scope": inc.scope.value, "target": inc.scope_target, "mode": inc.mode.value},
        "environment": inc.environment_summary,
        "classification": inc.classification.model_dump(mode="json"),
        "timeline": [
            {
                "time": fmt_time(e.time_ms) if e.time_ms else "",
                "quality": e.quality.value,
                "lane": e.lane,
                "kind": e.kind,
                "severity": e.severity.value,
                "label": e.label,
                "duration": fmt_ms(e.end_ms - e.time_ms) if e.end_ms and e.time_ms else "",
            }
            for e in tl[:max_timeline]
        ],
        "timeline_notes": inc.timeline.notes,
        "critical_path": [s.model_dump(mode="json") for s in inc.timeline.critical_path],
        "components": inc.classification.affected_components,
        "symptoms": [
            {"title": h.title, "description": h.description[:400], "explained_by": h.explained_by} for h in symptoms
        ],
        "hypotheses": [
            {
                "rank": h.rank,
                "id": h.id,
                "title": h.title,
                "status": h.status.value,
                "confidence": h.confidence,
                "category": h.category.value,
                "description": h.description,
                "initiating": h.initiating,
                "explains": h.explains,
                "explained_by": h.explained_by,
                "alternatives": h.alternatives,
                "confidence_explanation": h.confidence_explanation,
                "supporting": h.supporting_evidence[:20],
                "contradictory": h.contradictory_evidence[:20],
                "sources": h.evidence_sources,
                "verification": h.verification,
            }
            for h in roots
        ],
        "supporting": [r for r in (ev_row(e) for e in cited[:max_evidence]) if r],
        "contradictory": [r for r in (ev_row(e) for e in against[:max_evidence]) if r],
        "contributing": [
            {"title": h.title, "status": h.status.value, "confidence": h.confidence, "description": h.description[:400]}
            for h in contributing
        ],
        "history": inc.comparisons + ([{"similar_incidents": inc.similar_incidents}] if inc.similar_incidents else []),
        "remediation": [r.model_dump(mode="json") for r in inc.recommendations],
        "verification": [{"hypothesis": h.title, "procedure": h.verification} for h in roots if h.verification]
        + [{"hypothesis": r.title, "procedure": r.verification} for r in inc.recommendations if r.verification],
        "prevention": list(
            dict.fromkeys(
                [h.prevention for h in roots if h.prevention]
                + [r.prevention for r in inc.recommendations if r.prevention]
                + RemediationEngine.checklist([inc.classification.primary, *inc.classification.secondary])
            )
        ),
        "coverage": [c.model_dump(mode="json") for c in inc.coverage],
        "limitations": [lim.model_dump(mode="json") for lim in inc.limitations],
        "provenance": {
            "evidence_records": len(inc.evidence),
            "original": sum(1 for e in inc.evidence if not e.is_derived),
            "derived": sum(1 for e in inc.evidence if e.is_derived),
            "by_source": _count(e.source_type.value for e in inc.evidence),
            "note": "Integrity hashes detect modification of evidence records after collection; they do not prove where a "
            "record came from or establish legal chain of custody.",
        },
        "appendix": {
            "findings": [
                {
                    "rule": f.rule_id,
                    "role": f.role.value,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "title": f.title,
                    "summary": f.summary,
                }
                for f in inc.findings
                if f.role is not FindingRole.LIMITATION
            ],
            "rules": {
                "fired": sum(1 for t in inc.rule_trace if t.status == "fired"),
                "passed": sum(1 for t in inc.rule_trace if t.status == "passed"),
                "skipped": sum(1 for t in inc.rule_trace if t.status == "skipped"),
                "errors": [t.model_dump() for t in inc.rule_trace if t.status == "error"],
            },
            "signature_matches": inc.signature_matches,
            "ai_notes": [n.model_dump(mode="json") for n in inc.ai_notes],
            "annotations": [a.model_dump(mode="json") for a in inc.annotations],
        },
    }


def _count(values: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out
