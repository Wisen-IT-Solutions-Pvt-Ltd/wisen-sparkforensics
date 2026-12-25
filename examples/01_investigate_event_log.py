"""Investigate a failed application from its event log: root causes, evidence and an HTML report."""

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator

incident = EventLogInvestigator().investigate(REAL / "worker-crash.jsonl.gz")

incident.summary()
incident.show_root_causes()
incident.show_recommendations()

top = incident.top_hypothesis
if top is not None:
    print(f"top hypothesis: {top.title} ({top.status.value}, confidence {top.confidence:.2f})")
    print("supporting evidence:", ", ".join(top.supporting_evidence[:5]))
print("wrote", incident.export(OUT / "worker-crash.html"))
