"""The investigation result: an incident with evidence, findings, hypotheses and a timeline."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .common import SCHEMA_VERSION, HypothesisStatus, InvestigationStatus, Mode, Scope
from .evidence import Evidence
from .execution import ExecutionModel
from .findings import Classification, CoverageItem, Finding, Limitation, Recommendation, RootCauseHypothesis, RuleTrace
from .timeline import Timeline


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AINote(BaseModel):
    """Text produced by an AI provider. Kept apart from evidence and never treated as evidence."""

    provider: str
    model: str
    task: str
    created_at: datetime = Field(default_factory=_now)
    content: dict[str, Any] = Field(default_factory=dict)
    disclaimer: str = "AI-generated suggestion; not verified evidence."


class Annotation(BaseModel):
    author: str = ""
    created_at: datetime = Field(default_factory=_now)
    text: str


class Incident(BaseModel):
    schema_version: str = SCHEMA_VERSION
    id: str
    investigation_id: str
    title: str = ""
    created_at: datetime = Field(default_factory=_now)
    completed_at: datetime | None = None
    status: InvestigationStatus = InvestigationStatus.RUNNING
    mode: Mode = Mode.OFFLINE
    scope: Scope = Scope.APPLICATION
    scope_target: str | None = None  # e.g. executor id or stage id for focused investigations
    application_id: str | None = None
    application_name: str = ""
    spark_version: str | None = None
    tool_version: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    hypotheses: list[RootCauseHypothesis] = Field(default_factory=list)
    recommendations: list[Recommendation] = Field(default_factory=list)
    classification: Classification = Field(default_factory=Classification)
    timeline: Timeline = Field(default_factory=Timeline)
    coverage: list[CoverageItem] = Field(default_factory=list)
    limitations: list[Limitation] = Field(default_factory=list)
    rule_trace: list[RuleTrace] = Field(default_factory=list)
    failure_signature: str | None = None
    signature_tokens: list[str] = Field(default_factory=list)  # what the signature hashes (for similarity)
    signature_matches: list[dict[str, Any]] = Field(default_factory=list)
    anomalies: list[dict[str, Any]] = Field(default_factory=list)
    comparisons: list[dict[str, Any]] = Field(default_factory=list)
    similar_incidents: list[dict[str, Any]] = Field(default_factory=list)
    execution: ExecutionModel | None = None
    environment_summary: dict[str, Any] = Field(default_factory=dict)
    ai_notes: list[AINote] = Field(default_factory=list)
    annotations: list[Annotation] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    resolution_status: str = "open"  # open, mitigated, resolved, wont-fix
    confirmed_root_cause: str | None = None  # set by a person, never by the tool
    redacted: bool = True

    # ------------------------------------------------------------------ views
    @property
    def root_causes(self) -> list[RootCauseHypothesis]:
        """Hypotheses ranked by confidence; symptoms and contributing factors excluded."""
        keep = (HypothesisStatus.CONFIRMED, HypothesisStatus.PROBABLE, HypothesisStatus.POSSIBLE)
        return sorted((h for h in self.hypotheses if h.status in keep), key=lambda h: h.rank)

    @property
    def top_hypothesis(self) -> RootCauseHypothesis | None:
        rc = self.root_causes
        return rc[0] if rc else None

    @property
    def is_inconclusive(self) -> bool:
        return self.status is InvestigationStatus.INCONCLUSIVE

    def evidence_by_id(self) -> dict[str, Evidence]:
        return {e.id: e for e in self.evidence}

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        return self.evidence_by_id().get(evidence_id)

    def finding(self, finding_id: str) -> Finding | None:
        return next((f for f in self.findings if f.id == finding_id), None)

    def hypothesis(self, hypothesis_id: str) -> RootCauseHypothesis | None:
        return next((h for h in self.hypotheses if h.id == hypothesis_id or h.key == hypothesis_id), None)

    # ------------------------------------------------------------------ console output
    def summary(self, *, console: Any = None) -> str:
        """Print a short summary to the terminal and return it as plain text."""
        from ..reporting.console import print_summary

        return print_summary(self, console=console)

    def show_root_causes(self, *, console: Any = None) -> str:
        from ..reporting.console import print_root_causes

        return print_root_causes(self, console=console)

    def show_timeline(self, *, console: Any = None, limit: int = 60) -> str:
        from ..reporting.console import print_timeline

        return print_timeline(self, console=console, limit=limit)

    def show_evidence(self, *, console: Any = None, limit: int = 50) -> str:
        from ..reporting.console import print_evidence

        return print_evidence(self, console=console, limit=limit)

    def show_recommendations(self, *, console: Any = None) -> str:
        from ..reporting.console import print_recommendations

        return print_recommendations(self, console=console)

    # ------------------------------------------------------------------ export
    def export(self, path: str | Path, *, format: str | None = None) -> Path:
        """Write a report. The format comes from the extension (.html .json .md .txt .csv .pdf)."""
        from ..reporting.exporters import export_incident

        return export_incident(self, path, format=format)

    def export_bundle(self, path: str | Path, *, redact_sensitive: bool = True, include_execution: bool = True) -> Path:
        """Write a portable investigation bundle (zip with manifest and SHA-256 hashes)."""
        from ..evidence.bundle import write_bundle

        return write_bundle(self, path, redact_sensitive=redact_sensitive, include_execution=include_execution)

    def to_json(self, *, indent: int | None = 2, include_execution: bool = True) -> str:
        exclude = None if include_execution else {"execution"}
        return self.model_dump_json(indent=indent, exclude=exclude)

    def to_dict(self, *, include_execution: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.to_json(indent=None, include_execution=include_execution))
        return data

    @classmethod
    def from_json(cls, text: str | bytes) -> Incident:
        return cls.model_validate_json(text)

    @classmethod
    def load(cls, path: str | Path) -> Incident:
        from ..security.safe_io import read_text_limited

        return cls.from_json(read_text_limited(Path(path)))
