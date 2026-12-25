"""Focus on one executor: why it was removed, which tasks it lost, and what the platform said.

Uses a synthetic scenario (a YARN container killed for exceeding its memory limit) because a local
Spark run cannot produce real YARN diagnostics.
"""

from _common import SYN
from wisen_sparkforensics import ExecutorInvestigator
from wisen_sparkforensics.eventlogs import load_event_logs

d = SYN / "container-memory-kill"
model = load_event_logs(d / "eventlog.jsonl")[0]
lost = next(e for e in model.executors if e.removed_ms is not None)

report = ExecutorInvestigator(d / "eventlog.jsonl").investigate(lost.executor_id, platform=d / "yarn-app.json")
report.summary()
report.show_findings()
print("removal:", report.data["removal_kind"], "| expected:", report.data["removal_expected"])
print("failed tasks on this executor:", len(report.data["failed_tasks"]))
