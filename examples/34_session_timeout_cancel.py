"""Bounded investigations: a time budget and cancellation keep partial results usable."""

from _common import OUT, REAL
from wisen_sparkforensics import ForensicInvestigation
from wisen_sparkforensics.core import InvestigationSession

session = InvestigationSession(timeout_s=120, checkpoint_dir=OUT / "checkpoints")
incident = ForensicInvestigation(session=session).add_event_log(REAL / "streaming-state.jsonl.gz").run()
print("status:", incident.status.value, "| elapsed:", round(session.elapsed_s, 2), "s")

cancelled = InvestigationSession()
cancelled.cancel()
partial = ForensicInvestigation(session=cancelled).add_event_log(REAL / "skew.jsonl.gz").run()
print("cancelled run status:", partial.status.value, "| limitations:", [x.code for x in partial.limitations])
