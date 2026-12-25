"""Optional interoperability with ``wisen-sparkoptimizer`` through versioned JSON, not imports.

Neither package depends on the other. Optimizer reports (``sparkoptimizer analyze ... --format json``)
are read as evidence; forensics exports a run summary and plan fingerprints the optimizer can
read. The interchange schema is ``wisen-interchange/1``:

.. code-block:: json

    {"schema": "wisen-interchange/1", "producer": "wisen-sparkforensics", "workload_fingerprint": "wl:...",
     "application_id": "...", "plan_fingerprints": ["plan:..."], "incidents": [{"id": "INC-...", "signature": "sig1:..."}]}
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..exceptions import EvidenceSourceError
from ..models.incident import Incident
from ..security.safe_io import read_text_limited

INTERCHANGE_SCHEMA = "wisen-interchange/1"


def load_optimizer_report(path: str | Path, *, limit: int = 1000) -> list[dict[str, Any]]:
    """Findings/recommendations from a wisen-sparkoptimizer JSON report, normalized and bounded."""
    doc = json.loads(read_text_limited(Path(path), 256 * 1024 * 1024))
    if not isinstance(doc, dict):
        raise EvidenceSourceError(f"{path}: not a sparkoptimizer JSON report")
    items = doc.get("recommendations") or doc.get("findings") or []
    out = []
    for it in items[:limit]:
        if not isinstance(it, dict):
            continue
        out.append(
            {
                "id": str(it.get("id") or it.get("rule_id") or ""),
                "rule_id": it.get("rule_id") or (it.get("rules") or [None])[0],
                "title": str(it.get("title") or it.get("name") or "")[:300],
                "severity": it.get("severity"),
                "category": it.get("category"),
                "confidence": it.get("confidence"),
                "summary": str(it.get("summary") or it.get("description") or "")[:1000],
            }
        )
    if not out and "score" not in doc:
        raise EvidenceSourceError(f"{path}: no findings or recommendations found")
    return out


def export_interchange(incident: Incident) -> dict[str, Any]:
    from ..comparison.summary import summarize

    summary = summarize(incident.execution) if incident.execution else None
    return {
        "schema": INTERCHANGE_SCHEMA,
        "producer": "wisen-sparkforensics",
        "producer_version": incident.tool_version,
        "application_id": incident.application_id,
        "workload_fingerprint": summary.workload_fingerprint if summary else None,
        "plan_fingerprints": summary.plan_fingerprints if summary else [],
        "duration_ms": summary.duration_ms if summary else None,
        "incidents": [
            {
                "id": incident.id,
                "signature": incident.failure_signature,
                "category": incident.classification.primary,
                "severity": incident.classification.severity.value,
                "status": incident.status.value,
            }
        ],
    }


def write_interchange(incident: Incident, path: str | Path) -> Path:
    p = Path(path)
    p.write_text(json.dumps(export_interchange(incident), indent=2), encoding="utf-8")
    return p
