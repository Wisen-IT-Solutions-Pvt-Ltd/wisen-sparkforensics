"""Evidence records: the unit every finding and hypothesis must point back to."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from .common import EvidenceOrigin, Reliability, SourceType, TimestampQuality


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def canonical_json(value: Any) -> str:
    """Stable JSON used for hashing (sorted keys, no whitespace, non-JSON values as strings)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


class Evidence(BaseModel):
    """One piece of evidence, original (copied from a source) or derived (computed from others).

    ``integrity_hash`` covers the content fields (source, location, time, components, category,
    summary, attributes). It detects later modification of the record; it does not prove where the
    record came from or establish a legal chain of custody.
    """

    id: str
    investigation_id: str | None = None
    source_type: SourceType
    source_location: str = ""
    collected_at: datetime = Field(default_factory=_utcnow)
    event_time_ms: int | None = None
    time_quality: TimestampQuality = TimestampQuality.OBSERVED
    clock: str = "driver"  # whose clock produced event_time_ms (driver, executor:<id>, host:<name>, platform)
    components: dict[str, str] = Field(default_factory=dict)  # e.g. {"stage": "3.0", "executor": "7"}
    category: str
    summary: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    reliability: Reliability = Reliability.AUTHORITATIVE
    origin: EvidenceOrigin = EvidenceOrigin.ORIGINAL
    derived_from: list[str] = Field(default_factory=list)
    redacted: bool = True
    integrity_hash: str | None = None
    tags: list[str] = Field(default_factory=list)

    def content(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type.value,
            "source_location": self.source_location,
            "event_time_ms": self.event_time_ms,
            "components": self.components,
            "category": self.category,
            "summary": self.summary,
            "attributes": self.attributes,
            "origin": self.origin.value,
            "derived_from": sorted(self.derived_from),
        }

    def compute_hash(self) -> str:
        return "sha256:" + hashlib.sha256(canonical_json(self.content()).encode("utf-8")).hexdigest()

    def seal(self) -> Evidence:
        self.integrity_hash = self.compute_hash()
        return self

    def verify(self) -> bool:
        return self.integrity_hash is not None and self.integrity_hash == self.compute_hash()

    @property
    def is_derived(self) -> bool:
        return self.origin is EvidenceOrigin.DERIVED


def evidence_id(source_type: SourceType, location: str, category: str, key: str) -> str:
    """Deterministic identifier, so collecting the same record twice deduplicates."""
    digest = hashlib.sha256(f"{source_type.value}|{location}|{category}|{key}".encode()).hexdigest()
    return f"EV-{digest[:16]}"
