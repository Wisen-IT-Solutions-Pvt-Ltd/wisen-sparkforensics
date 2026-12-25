"""Combine an event log, a driver log, a GC log and platform events in one investigation.

Every source is recorded in the coverage list, so a missing or unreadable source is visible
instead of silently ignored.
"""

from _common import SYN
from wisen_sparkforensics import ForensicInvestigation

d = SYN / "heartbeat-gc"
incident = (
    ForensicInvestigation()
    .add_event_log(d / "eventlog.jsonl")
    .add_log(d / "driver.log", role="driver")
    .add_gc_log(d / "executor-3-gc.log")
    .add_log(d / "missing-executor.log")  # deliberately missing: reported, not fatal
    .run()
)
for item in incident.coverage:
    print(f"{item.status:>12}  {item.source}  {item.detail}")
for limitation in incident.limitations:
    print("limitation:", limitation.message)
incident.show_root_causes()
