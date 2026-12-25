"""Expose investigation metrics for Prometheus (low-cardinality labels: no app or incident ids)."""

from _common import REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.observability import PrometheusMetrics

metrics = PrometheusMetrics()
for name in ("worker-crash", "udf-failure", "healthy-baseline"):
    metrics.observe(EventLogInvestigator().investigate(REAL / f"{name}.jsonl.gz"))
text = metrics.exposition().decode()
print("\n".join(line for line in text.splitlines() if line.startswith("sparkforensics_")))
