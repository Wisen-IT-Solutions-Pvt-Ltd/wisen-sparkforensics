"""Structured Streaming: batch latency, backlog, state growth and the bottleneck stage of a query."""

from _common import SYN
from wisen_sparkforensics import StreamingInvestigator

report = StreamingInvestigator().investigate(progress=SYN / "streaming-lag" / "progress.jsonl")
report.show_bottlenecks()
report.show_failure_hypotheses()
