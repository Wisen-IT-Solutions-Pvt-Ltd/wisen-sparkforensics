"""Portable investigation bundles (``.sparkforensics`` zip files).

Layout::

    manifest.json            schema, versions, file list with SHA-256 hashes and sizes
    metadata.json            incident identity, status, classification, signature
    incident.json            the full incident (evidence, findings, hypotheses, timeline...)
    evidence/evidence.jsonl  normalized evidence, one record per line (original and derived marked)
    findings.json, hypotheses.json, timeline.json
    report.html, report.md   human-readable reports
    execution.json           reconstructed execution model (optional)

Verification checks every file hash in the manifest, that no unlisted files are present, and every
evidence record's own integrity hash. A matching hash shows the content has not changed since
the bundle was written; it does not prove who wrote it, where the evidence came from, or establish
legal chain of custody.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .._version import __version__
from ..config import ForensicsConfig
from ..exceptions import IntegrityError
from ..models.common import SCHEMA_VERSION
from ..models.incident import Incident
from ..security.redaction import Redactor
from ..security.safe_io import SafeZipReader

BUNDLE_SCHEMA = "wisen-sparkforensics/bundle"
BUNDLE_VERSION = "1"
_FIXED_TIME = (2020, 1, 1, 0, 0, 0)  # reproducible archives: fixed member timestamps


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_redactor() -> Redactor:
    return Redactor(redact_paths=True, redact_hosts=True, redact_emails=True, redact_pii=True, redact_sql_literals=True)


def redact_incident(inc: Incident, redactor: Redactor) -> Incident:
    data = json.loads(inc.to_json(indent=None))
    clean = redactor.redact_any(data)
    for k in ("id", "investigation_id", "failure_signature", "schema_version", "tool_version"):
        clean[k] = data.get(k)
    for ev, orig in zip(clean.get("evidence", []), data.get("evidence", []), strict=False):
        for k in ("id", "investigation_id", "derived_from", "integrity_hash"):
            ev[k] = orig.get(k)
    out = Incident.model_validate(clean)
    for ev in out.evidence:
        ev.seal()  # content changed by redaction: reseal so verification describes the exported content
    out.redacted = True
    return out


def write_bundle(
    inc: Incident, path: str | Path, *, redact_sensitive: bool = True, include_execution: bool = True
) -> Path:
    from ..reporting.exporters import to_markdown
    from ..reporting.html import render_incident_html

    out = Path(path)
    if out.suffix != ".sparkforensics":
        out = out.with_suffix(".sparkforensics")
    data = redact_incident(inc, strict_redactor()) if redact_sensitive else inc
    files: dict[str, bytes] = {}
    files["incident.json"] = data.to_json(indent=1, include_execution=include_execution).encode("utf-8")
    files["evidence/evidence.jsonl"] = "".join(e.model_dump_json() + "\n" for e in data.evidence).encode("utf-8")
    files["findings.json"] = json.dumps([f.model_dump(mode="json") for f in data.findings], indent=1).encode("utf-8")
    files["hypotheses.json"] = json.dumps([h.model_dump(mode="json") for h in data.hypotheses], indent=1).encode(
        "utf-8"
    )
    files["timeline.json"] = data.timeline.model_dump_json(indent=1).encode("utf-8")
    files["report.html"] = render_incident_html(data).encode("utf-8")
    files["report.md"] = to_markdown(data).encode("utf-8")
    if include_execution and data.execution is not None:
        files["execution.json"] = data.execution.model_dump_json().encode("utf-8")
    files["metadata.json"] = json.dumps(
        {
            "incident_id": data.id,
            "investigation_id": data.investigation_id,
            "title": data.title,
            "status": data.status.value,
            "application_id": data.application_id,
            "spark_version": data.spark_version,
            "classification": data.classification.primary,
            "severity": data.classification.severity.value,
            "signature": data.failure_signature,
            "created_at": data.created_at.isoformat(),
            "evidence_records": len(data.evidence),
        },
        indent=1,
    ).encode("utf-8")
    manifest = {
        "schema": BUNDLE_SCHEMA,
        "bundle_version": BUNDLE_VERSION,
        "data_schema_version": SCHEMA_VERSION,
        "tool": "wisen-sparkforensics",
        "tool_version": __version__,
        "written_at": datetime.now(timezone.utc).isoformat(),
        "incident_id": data.id,
        "redaction": "strict (secrets, PII, emails, hosts, paths, SQL literals)"
        if redact_sensitive
        else "collection-time redaction only",
        "files": [{"path": p, "sha256": _sha(b), "bytes": len(b)} for p, b in sorted(files.items())],
        "integrity_note": "SHA-256 hashes detect changes after writing; they do not authenticate the author or the evidence sources.",
    }
    files["manifest.json"] = json.dumps(manifest, indent=1).encode("utf-8")
    tmp = out.with_suffix(".sparkforensics.tmp")
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=_FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[name])
    tmp.replace(out)
    return out


@dataclass
class Bundle:
    path: Path
    manifest: dict[str, Any]
    incident: Incident
    problems: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.problems

    def summary(self) -> dict[str, Any]:
        inc = self.incident
        return {
            "path": str(self.path),
            "valid": self.valid,
            "problems": self.problems,
            "incident_id": inc.id,
            "title": inc.title,
            "status": inc.status.value,
            "classification": inc.classification.primary,
            "severity": inc.classification.severity.value,
            "signature": inc.failure_signature,
            "evidence": len(inc.evidence),
            "findings": len(inc.findings),
            "hypotheses": [
                {"title": h.title, "status": h.status.value, "confidence": h.confidence} for h in inc.root_causes[:5]
            ],
            "files": [f["path"] for f in self.manifest.get("files", [])],
            "tool_version": self.manifest.get("tool_version"),
            "written_at": self.manifest.get("written_at"),
            "redaction": self.manifest.get("redaction"),
        }


def read_bundle(path: str | Path, *, config: ForensicsConfig | None = None, verify: bool = True) -> Bundle:
    cfg = config or ForensicsConfig()
    p = Path(path)
    with SafeZipReader(
        p,
        max_total_bytes=cfg.limits.max_archive_bytes,
        max_members=cfg.limits.max_archive_members,
        max_ratio=cfg.limits.max_compression_ratio,
    ) as zr:
        names = set(zr.names())
        if "manifest.json" not in names:
            raise IntegrityError(f"{p}: no manifest.json")
        manifest = json.loads(zr.read("manifest.json"))
        if manifest.get("schema") != BUNDLE_SCHEMA:
            raise IntegrityError(f"{p}: not a wisen-sparkforensics bundle (schema {manifest.get('schema')!r})")
        problems: list[str] = []
        listed = {f["path"]: f for f in manifest.get("files", [])}
        contents: dict[str, bytes] = {}
        for name, meta in listed.items():
            if name not in names:
                problems.append(f"missing file {name}")
                continue
            data = zr.read(name)
            contents[name] = data
            if verify and _sha(data) != meta.get("sha256"):
                problems.append(f"hash mismatch for {name}")
        extra = names - set(listed) - {"manifest.json"}
        if extra:
            problems.append("files not listed in the manifest: " + ", ".join(sorted(extra)))
        if "incident.json" not in contents:
            raise IntegrityError(f"{p}: incident.json missing")
        inc = Incident.from_json(contents["incident.json"])
        if verify:
            bad = [e.id for e in inc.evidence if e.integrity_hash and not e.verify()]
            if bad:
                problems.append(f"{len(bad)} evidence record(s) fail their integrity hash: {', '.join(bad[:5])}")
            ev_ids = {e.id for e in inc.evidence}
            dangling = {e for f in inc.findings for e in f.evidence_ids if e not in ev_ids}
            if dangling:
                problems.append(f"{len(dangling)} finding evidence reference(s) point to missing records")
    return Bundle(p, manifest, inc, problems)


def verify_bundle(path: str | Path, *, config: ForensicsConfig | None = None) -> Bundle:
    return read_bundle(path, config=config, verify=True)
