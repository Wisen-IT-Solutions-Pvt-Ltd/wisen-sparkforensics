"""Export one incident as HTML, Markdown, JSON, plain text and an evidence CSV."""

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.evidence import write_evidence_csv
from wisen_sparkforensics.reporting import executive_summary

incident = EventLogInvestigator().investigate(REAL / "max-result-size.jsonl.gz")
print(executive_summary(incident))
for ext in ("html", "md", "json", "txt"):
    print("wrote", incident.export(OUT / f"max-result-size.{ext}"))
print("wrote", write_evidence_csv(incident.evidence, OUT / "max-result-size-evidence.csv"))
