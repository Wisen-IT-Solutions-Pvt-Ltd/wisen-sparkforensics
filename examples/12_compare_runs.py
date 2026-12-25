"""Compare a healthy baseline run with a later run of the same workload."""

from _common import REAL
from wisen_sparkforensics import ExecutionComparator
from wisen_sparkforensics.reporting.console import print_comparison

result = ExecutionComparator().compare(REAL / "healthy-baseline.jsonl.gz", REAL / "healthy-drift.jsonl.gz")
print("same workload:", result.workload_match)
print_comparison(result, limit=15)
