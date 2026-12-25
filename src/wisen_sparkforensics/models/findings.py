"""Findings (rule outcomes), root-cause hypotheses, recommendations and classification."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from .common import Category, Complexity, FindingRole, HypothesisStatus, RiskLevel, Severity


class Finding(BaseModel):
    """One diagnostic rule outcome, tied to evidence."""

    id: str  # FND-<rule>-<subject hash>
    rule_id: str
    rule_version: str = "1"
    title: str
    category: Category
    severity: Severity
    confidence: float  # 0..1, how strongly the evidence supports this specific claim
    role: FindingRole = FindingRole.CAUSE
    hypothesis: str | None = None  # key of the root-cause hypothesis this finding supports
    summary: str
    subject: str = ""  # component the finding is about, e.g. "executor 7", "stage 3.0"
    components: dict[str, str] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    confirming: bool = False  # the evidence states the cause directly (e.g. "Container killed ... memory limits")
    time_ms: int | None = None  # earliest time of the supporting evidence (driver clock)
    attributes: dict[str, Any] = Field(default_factory=dict)
    remediation: str = ""
    verification: str = ""


class Recommendation(BaseModel):
    """Remediation guidance. Never executed automatically; never guaranteed to resolve the incident."""

    id: str
    finding_ids: list[str] = Field(default_factory=list)
    hypothesis_id: str | None = None
    kind: str = "configuration"  # configuration, code, dependency, infrastructure, data, monitoring, process
    title: str
    proposal: str
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    expected_effect: str = ""
    complexity: Complexity = Complexity.MEDIUM
    risk: RiskLevel = RiskLevel.LOW
    required_permissions: str = ""
    environments: list[str] = Field(default_factory=list)
    verification: str = ""
    rollback: str = ""
    prevention: str = ""
    config_changes: dict[str, str] = Field(default_factory=dict)
    caveat: str = (
        "Validate in a non-production run first; this recommendation is not guaranteed to resolve the incident."
    )


class RootCauseHypothesis(BaseModel):
    id: str  # RC-<key>
    key: str  # e.g. "executor-container-memory-limit"
    title: str
    description: str
    category: Category
    status: HypothesisStatus
    confidence: float  # 0..1 after support, contradiction and causal ordering
    confidence_explanation: list[str] = Field(default_factory=list)
    rank: int = 0
    affected_components: list[str] = Field(default_factory=list)
    supporting_findings: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    contradictory_findings: list[str] = Field(default_factory=list)
    contributing_factors: list[str] = Field(default_factory=list)  # finding ids
    explains: list[str] = Field(default_factory=list)  # hypothesis ids this one is upstream of
    explained_by: list[str] = Field(default_factory=list)
    alternatives: list[str] = Field(default_factory=list)  # competing hypothesis ids
    initiating: bool = False  # earliest event in the causal chain
    first_seen_ms: int | None = None
    remediation: list[str] = Field(default_factory=list)  # recommendation ids
    verification: str = ""
    prevention: str = ""
    evidence_sources: list[str] = Field(default_factory=list)  # provenance: source types involved


class Classification(BaseModel):
    primary: str = Category.UNKNOWN.value
    primary_label: str = "Unknown failure"
    secondary: list[str] = Field(default_factory=list)
    path: list[str] = Field(default_factory=list)  # hierarchy, e.g. ["executor", "executor/container-memory"]
    severity: Severity = Severity.INFO
    confidence: float = 0.0
    affected_components: list[str] = Field(default_factory=list)
    impact: dict[str, Any] = Field(default_factory=dict)
    impact_summary: str = ""
    recurrence: dict[str, Any] = Field(default_factory=dict)
    explanation: list[str] = Field(default_factory=list)


class CoverageItem(BaseModel):
    source: str
    status: str  # collected, unavailable, failed, not-requested, skipped
    detail: str = ""
    records: int = 0


class Limitation(BaseModel):
    code: str
    message: str
    impact: str = ""


class RuleTrace(BaseModel):
    rule_id: str
    status: str  # fired, passed, skipped, suppressed, error
    reason: str = ""
    duration_ms: float = 0.0
    findings: int = 0
