"""Forensic timeline: events from every source on one clock, the critical path and idle gaps."""

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.eventlogs import load_event_logs
from wisen_sparkforensics.timeline import critical_path, export_timeline, job_gaps

log = REAL / "skew.jsonl.gz"
incident = EventLogInvestigator().investigate(log)
incident.show_timeline(limit=20)

model = load_event_logs(log)[0]
print("critical path:", " -> ".join(step.node for step in critical_path(model)))
print("gaps over 1 s between jobs:", [round(g.duration_ms) for g in job_gaps(model, 1000)])
print("wrote", export_timeline(incident.timeline, OUT / "skew-timeline.html"))
