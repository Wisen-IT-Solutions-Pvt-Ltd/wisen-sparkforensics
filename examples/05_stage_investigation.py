"""Focus on one stage: attempts, failure reasons and the findings that mention it."""

from _common import REAL
from wisen_sparkforensics import StageInvestigator
from wisen_sparkforensics.eventlogs import load_event_logs

log = REAL / "transient-retry.jsonl.gz"
model = load_event_logs(log)[0]
stage_id = max(model.stages, key=lambda s: s.failed).stage_id

report = StageInvestigator(log).investigate(stage_id)
for attempt in report.data["attempts"]:
    print(attempt)
report.show_findings()
