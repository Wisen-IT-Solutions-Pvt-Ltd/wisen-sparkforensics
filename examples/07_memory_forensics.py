"""Memory forensics: spills, peak execution memory, heap usage over time and GC behaviour."""

import json

from _common import SYN
from wisen_sparkforensics import MemoryForensics

d = SYN / "heartbeat-gc"  # synthetic: executor GC thrashing until heartbeats time out
report = MemoryForensics().analyze(event_log=d / "eventlog.jsonl", gc_log=d / "executor-3-gc.log")
print(json.dumps(report.data["gc_logs"], indent=2, default=str)[:1500])
print("total disk spill bytes:", report.data["total_disk_spill"])
report.show_findings()
