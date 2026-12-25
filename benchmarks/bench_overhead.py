"""Measure the framework's own overhead: parse throughput, peak memory, rule and report time.

    python benchmarks/bench_overhead.py [--tasks 200000] [--out benchmarks/results/overhead.json]

Generates a synthetic event log (Spark JSON shapes) with the requested number of task events,
then times parsing, a full investigation and HTML rendering, and records tracemalloc peaks.
Numbers depend on the machine; the JSON records the platform they came from.
"""

from __future__ import annotations

import argparse
import gzip
import json
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from builders import EventLogBuilder, exception_failure, metrics  # noqa: E402
from wisen_sparkforensics import __version__  # noqa: E402
from wisen_sparkforensics.eventlogs import load_event_logs  # noqa: E402
from wisen_sparkforensics.investigation import ForensicInvestigation  # noqa: E402


def make_log(path: Path, tasks: int, executors: int = 50, stages: int = 20) -> Path:
    b = EventLogBuilder(name="bench")
    for i in range(1, executors + 1):
        b.executor(str(i), host=f"node-{i % 25}")
    per = tasks // stages
    b.job(0, list(range(stages)), at=1000)
    tid = 0
    for s in range(stages):
        b.stage(s, n=per, at=2000 + s * 100000, parents=[s - 1] if s else [])
        for p in range(per):
            ex = str(1 + tid % executors)
            end = exception_failure("java.lang.RuntimeException: bad row") if tid % 997 == 0 else None
            b.task(
                s,
                tid,
                index=p,
                executor=ex,
                host=f"node-{int(ex) % 25}",
                launch=2100 + s * 100000 + p,
                duration=500 + (p % 50) * 10,
                end=end,
                m=metrics(run=480, shuffle_read=1_000_000, records=1000),
                start_event=False,
            )
            tid += 1
        b.stage_end(s, n=per, at=2000 + s * 100000 + 99000, parents=[s - 1] if s else [], sub=2000 + s * 100000)
    b.job_end(0, at=stages * 100000 + 5000).end(stages * 100000 + 6000)
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        for e in b.events:
            fh.write(json.dumps(e) + "\n")
    return path


def timed(fn, repeat: int = 3):  # type: ignore[no-untyped-def]
    times, out = [], None
    for _ in range(repeat):
        t0 = time.perf_counter()
        out = fn()
        times.append(time.perf_counter() - t0)
    return statistics.median(times), out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", type=int, default=200000)
    ap.add_argument("--out", type=Path, default=ROOT / "benchmarks" / "results" / "overhead.json")
    ap.add_argument("--repeat", type=int, default=3)
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp())
    log = make_log(tmp / "bench.jsonl.gz", a.tasks)
    with gzip.open(log, "rb") as fh:
        raw_bytes = sum(len(line) for line in fh)
    parse_s, models = timed(lambda: load_event_logs(log), a.repeat)
    tracemalloc.start()
    load_event_logs(log)
    _, parse_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    inv_s, inc = timed(lambda: ForensicInvestigation().add_model(models[0]).run(), a.repeat)
    html_s, _ = timed(lambda: inc.export(tmp / "r.html"), a.repeat)
    result = {
        "tool_version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.processor() or platform.machine(),
        "task_events": a.tasks,
        "uncompressed_mib": round(raw_bytes / 2**20, 1),
        "parse_seconds": round(parse_s, 2),
        "parse_mib_per_second": round(raw_bytes / 2**20 / parse_s, 1),
        "parse_peak_python_mib": round(parse_peak / 2**20, 1),
        "investigation_seconds": round(inv_s, 2),
        "html_report_seconds": round(html_s, 3),
        "evidence_records": len(inc.evidence),
        "rules_run": sum(1 for t in inc.rule_trace if t.status in ("fired", "passed")),
        "repeat": a.repeat,
    }
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
