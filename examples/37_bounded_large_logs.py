"""Large event logs: memory stays bounded (reservoir samples, top-N slow tasks) and limits are explicit."""

import tracemalloc

from _common import REAL
from wisen_sparkforensics import ForensicsConfig, Limits
from wisen_sparkforensics.eventlogs import load_event_logs

config = ForensicsConfig(limits=Limits(max_task_samples_per_stage=500, max_slow_tasks_per_stage=10))
tracemalloc.start()
model = load_event_logs(REAL / "streaming-state.jsonl.gz", config)[0]
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print("stages:", len(model.stages), "| tasks ended:", sum(s.tasks_ended for s in model.stages))
print("peak Python memory while parsing:", round(peak / 2**20, 1), "MiB")
print("parse diagnostics:", model.diagnostics.model_dump(exclude_defaults=True))
