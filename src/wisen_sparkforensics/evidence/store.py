"""Evidence store: indexing, filtering, search, linking, deduplication, retention and export."""

from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..models.common import EvidenceOrigin, Reliability, SourceType, TimestampQuality
from ..models.evidence import Evidence, evidence_id
from ..security.redaction import DEFAULT_REDACTOR, Redactor

_TOKEN = re.compile(r"[\w.:-]+")


class EvidenceStore:
    """In-memory evidence index for one investigation, bounded by ``max_records``.

    Records are deduplicated by their deterministic id, sealed with an integrity hash when added,
    and redacted before they are stored (the redactor runs on summaries and attribute values).
    """

    def __init__(
        self,
        investigation_id: str | None = None,
        *,
        max_records: int = 50000,
        redactor: Redactor | None = None,
    ) -> None:
        self.investigation_id = investigation_id
        self.max_records = max_records
        self.redactor = redactor or DEFAULT_REDACTOR
        self._records: dict[str, Evidence] = {}
        self._by_category: dict[str, list[str]] = defaultdict(list)
        self._by_component: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._by_source: dict[SourceType, list[str]] = defaultdict(list)
        self.keys: dict[str, str] = {}  # logical key ("executor:3") -> evidence id
        self.links: list[tuple[str, str, str]] = []
        self.dropped = 0
        self.duplicates = 0

    # ------------------------------------------------------------------ adding
    def add(self, ev: Evidence, *, key: str | None = None) -> str | None:
        if ev.id in self._records:
            self.duplicates += 1
            if key:
                self.keys.setdefault(key, ev.id)
            return ev.id
        if len(self._records) >= self.max_records:
            self.dropped += 1
            return None
        if ev.investigation_id is None:
            ev.investigation_id = self.investigation_id
        if ev.integrity_hash is None:
            ev.seal()
        self._records[ev.id] = ev
        self._by_category[ev.category].append(ev.id)
        self._by_source[ev.source_type].append(ev.id)
        for k, v in ev.components.items():
            self._by_component[(k, str(v))].append(ev.id)
        if key:
            self.keys.setdefault(key, ev.id)
        return ev.id

    def record(
        self,
        source_type: SourceType,
        location: str,
        category: str,
        summary: str,
        *,
        key: str,
        time_ms: int | None = None,
        components: dict[str, Any] | None = None,
        attributes: dict[str, Any] | None = None,
        reliability: Reliability = Reliability.AUTHORITATIVE,
        clock: str = "driver",
        time_quality: TimestampQuality | None = None,
        tags: Iterable[str] = (),
        logical_key: str | None = None,
    ) -> str | None:
        """Add an original evidence record copied (and redacted) from a source."""
        comps = {str(k): str(v) for k, v in (components or {}).items() if v is not None}
        ev = Evidence(
            id=evidence_id(source_type, location, category, key),
            source_type=source_type,
            source_location=location,
            event_time_ms=time_ms,
            time_quality=time_quality
            or (TimestampQuality.OBSERVED if time_ms is not None else TimestampQuality.ABSENT),
            clock=clock,
            components=comps,
            category=category,
            summary=self.redactor.redact_text(summary)[:2000],
            attributes=self.redactor.redact_any(attributes or {}),
            reliability=reliability,
            origin=EvidenceOrigin.ORIGINAL,
            redacted=self.redactor.enabled,
            tags=list(tags),
        )
        return self.add(ev, key=logical_key)

    def derive(
        self,
        category: str,
        summary: str,
        *,
        derived_from: Iterable[str | None],
        key: str,
        time_ms: int | None = None,
        components: dict[str, Any] | None = None,
        attributes: dict[str, Any] | None = None,
        reliability: Reliability | None = None,
        time_quality: TimestampQuality | None = None,
        logical_key: str | None = None,
    ) -> str | None:
        """Add evidence computed from other evidence. Its reliability is the weakest of its inputs."""
        parents = [p for p in derived_from if p]
        rel = reliability
        if rel is None:
            rels = [self._records[p].reliability for p in parents if p in self._records]
            rel = min(rels, key=lambda r: r.weight) if rels else Reliability.MEDIUM
        comps = {str(k): str(v) for k, v in (components or {}).items() if v is not None}
        ev = Evidence(
            id=evidence_id(SourceType.DERIVED, "wisen-sparkforensics", category, key),
            source_type=SourceType.DERIVED,
            source_location="computed",
            event_time_ms=time_ms,
            time_quality=time_quality
            or (TimestampQuality.INFERRED if time_ms is not None else TimestampQuality.ABSENT),
            components=comps,
            category=category,
            summary=self.redactor.redact_text(summary)[:2000],
            attributes=self.redactor.redact_any(attributes or {}),
            reliability=rel,
            origin=EvidenceOrigin.DERIVED,
            derived_from=sorted(set(parents)),
            redacted=self.redactor.enabled,
        )
        return self.add(ev, key=logical_key)

    def link(self, source_id: str, target_id: str, relation: str) -> None:
        if source_id in self._records and target_id in self._records:
            item = (source_id, target_id, relation)
            if item not in self.links:
                self.links.append(item)

    # ------------------------------------------------------------------ reading
    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, evidence_id: object) -> bool:
        return evidence_id in self._records

    def __iter__(self) -> Iterator[Evidence]:
        return iter(self._records.values())

    def get(self, evidence_id: str | None) -> Evidence | None:
        return self._records.get(evidence_id) if evidence_id else None

    def by_key(self, key: str) -> str | None:
        return self.keys.get(key)

    def all(self) -> list[Evidence]:
        return list(self._records.values())

    def filter(
        self,
        *,
        category: str | None = None,
        categories: Iterable[str] | None = None,
        source_type: SourceType | None = None,
        component: tuple[str, str] | None = None,
        origin: EvidenceOrigin | None = None,
        start_ms: int | None = None,
        end_ms: int | None = None,
        text: str | None = None,
    ) -> list[Evidence]:
        if category is not None:
            ids: Iterable[str] = self._by_category.get(category, [])
        elif component is not None:
            ids = self._by_component.get((component[0], str(component[1])), [])
        elif source_type is not None:
            ids = self._by_source.get(source_type, [])
        else:
            ids = self._records.keys()
        cats = set(categories) if categories else None
        out = []
        for i in ids:
            ev = self._records[i]
            if cats is not None and ev.category not in cats:
                continue
            if source_type is not None and ev.source_type is not source_type:
                continue
            if component is not None and ev.components.get(component[0]) != str(component[1]):
                continue
            if origin is not None and ev.origin is not origin:
                continue
            if start_ms is not None and (ev.event_time_ms is None or ev.event_time_ms < start_ms):
                continue
            if end_ms is not None and (ev.event_time_ms is None or ev.event_time_ms > end_ms):
                continue
            if text is not None and not _matches(ev, text):
                continue
            out.append(ev)
        return sorted(out, key=lambda e: (e.event_time_ms is None, e.event_time_ms or 0, e.id))

    def search(self, query: str, limit: int = 100) -> list[Evidence]:
        """All query tokens must appear in the summary, category, components or attribute values."""
        return self.filter(text=query)[:limit]

    def coverage(self) -> dict[str, int]:
        return {s.value: len(ids) for s, ids in self._by_source.items()}

    # ------------------------------------------------------------------ integrity & retention
    def verify(self) -> list[str]:
        """Ids of records whose content no longer matches their integrity hash."""
        return [e.id for e in self._records.values() if not e.verify()]

    def apply_retention(self, *, max_age_days: float | None = None, keep_categories: Iterable[str] = ()) -> int:
        if max_age_days is None:
            return 0
        cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
        keep = set(keep_categories)
        removed = [i for i, e in self._records.items() if e.collected_at < cutoff and e.category not in keep]
        for i in removed:
            self._remove(i)
        return len(removed)

    def _remove(self, evidence_id: str) -> None:
        ev = self._records.pop(evidence_id)
        self._by_category[ev.category].remove(evidence_id)
        self._by_source[ev.source_type].remove(evidence_id)
        for k, v in ev.components.items():
            lst = self._by_component.get((k, str(v)))
            if lst and evidence_id in lst:
                lst.remove(evidence_id)
        self.keys = {k: v for k, v in self.keys.items() if v != evidence_id}
        self.links = [link for link in self.links if evidence_id not in link[:2]]

    # ------------------------------------------------------------------ export
    def export_jsonl(self, path: str | Path) -> Path:
        out = Path(path)
        with out.open("w", encoding="utf-8", newline="\n") as fh:
            for ev in self.filter():
                fh.write(ev.model_dump_json() + "\n")
        return out

    def export_csv(self, path: str | Path) -> Path:
        return write_evidence_csv(self.filter(), path)


def _matches(ev: Evidence, query: str) -> bool:
    hay = " ".join(
        [ev.summary, ev.category, ev.source_location, " ".join(f"{k}={v}" for k, v in ev.components.items())]
        + [str(v) for v in ev.attributes.values()]
    ).lower()
    return all(tok in hay for tok in (t.lower() for t in _TOKEN.findall(query)))


def write_evidence_csv(records: Iterable[Evidence], path: str | Path) -> Path:
    out = Path(path)
    with out.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(
            [
                "id",
                "origin",
                "source_type",
                "source_location",
                "event_time_ms",
                "time_quality",
                "clock",
                "category",
                "components",
                "summary",
                "reliability",
                "integrity_hash",
                "derived_from",
                "attributes",
            ]
        )
        for ev in records:
            w.writerow(
                [
                    ev.id,
                    ev.origin.value,
                    ev.source_type.value,
                    ev.source_location,
                    ev.event_time_ms,
                    ev.time_quality.value,
                    ev.clock,
                    ev.category,
                    ";".join(f"{k}={v}" for k, v in ev.components.items()),
                    _csv_safe(ev.summary),
                    ev.reliability.value,
                    ev.integrity_hash,
                    ";".join(ev.derived_from),
                    _csv_safe(json.dumps(ev.attributes, default=str)[:4000]),
                ]
            )
    return out


def _csv_safe(text: str) -> str:
    """Neutralize spreadsheet formula injection (cells starting with = + - @)."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
