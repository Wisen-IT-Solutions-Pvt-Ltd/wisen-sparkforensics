"""Portable, integrity-checked evidence bundles (redacted by default) for sharing with another team."""

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.evidence import read_bundle, verify_bundle

incident = EventLogInvestigator().investigate(REAL / "schema-mismatch.jsonl.gz")
path = incident.export_bundle(OUT / "schema-mismatch.sparkforensics")

bundle = verify_bundle(path)
print("valid:", bundle.valid)
print("summary:", bundle.summary())
again = read_bundle(path).incident
print("same incident after the round trip:", again.id == incident.id)
