"""Focus on one failed task: its attempts across executors and the exception it raised."""

from _common import REAL
from wisen_sparkforensics import TaskInvestigator
from wisen_sparkforensics.eventlogs import load_event_logs

log = REAL / "divide-by-zero.jsonl.gz"
failed = load_event_logs(log)[0].task_failures[0]

report = TaskInvestigator(event_log=log).investigate(failed.task_id)
for attempt in report.data["attempts_of_partition"]:
    print(attempt["task"], attempt["attempt"], attempt["status"], attempt["executor"], (attempt["reason"] or "")[:80])
report.show_findings()
