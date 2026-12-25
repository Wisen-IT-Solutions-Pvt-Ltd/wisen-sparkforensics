"""Overhead budgets for the framework itself (run with: pytest -m performance)."""

from __future__ import annotations

import sys
import time
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))

from bench_overhead import make_log  # noqa: E402

from wisen_sparkforensics.eventlogs import load_event_logs  # noqa: E402
from wisen_sparkforensics.investigation import ForensicInvestigation  # noqa: E402

pytestmark = pytest.mark.performance


def test_parse_memory_bounded_and_investigation_fast(tmp_path: Path) -> None:
    small = make_log(tmp_path / "s.jsonl.gz", 20000)
    big = make_log(tmp_path / "b.jsonl.gz", 100000)
    from wisen_sparkforensics.config import ForensicsConfig, Limits

    cfg = ForensicsConfig(limits=Limits(max_task_samples_per_stage=200))  # both logs exceed the reservoir cap
    peaks = []
    for log in (small, big):
        tracemalloc.start()
        m = load_event_logs(log, cfg)[0]
        peaks.append(tracemalloc.get_traced_memory()[1])
        tracemalloc.stop()
    # once the bounded per-stage samples are full, 5x the task events must not mean more memory
    assert peaks[1] < peaks[0] * 1.5, peaks
    t0 = time.perf_counter()
    inc = ForensicInvestigation().add_model(m).run()
    assert time.perf_counter() - t0 < 30
    assert inc.execution is not None and sum(s.tasks_ended for s in inc.execution.stages) == 100000
