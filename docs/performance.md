# Performance

## Measured overhead

`benchmarks/bench_overhead.py` builds a synthetic event log (one application, many stages, 200,000
task events), then measures:

- parsing (best of 3);
- peak Python memory while parsing (`tracemalloc`);
- the investigation;
- the HTML report.

The results are saved to `benchmarks/results/overhead.json`. One run, on one machine:

| | |
|---|---|
| Machine | Windows 11, Intel64 Family 6 Model 165 (laptop), Python 3.12.13 |
| Event log | 200,000 task events, 173.9 MiB uncompressed (gzip on disk) |
| Parse | 9.65 s, 18.0 MiB/s |
| Peak Python memory while parsing | 11.4 MiB |
| Investigation (171 rules run, 224 evidence records) | 0.04 s |
| HTML report | 0.008 s |

`tracemalloc` counts Python allocations only, not interpreter overhead or C-library buffers, so the
process RSS is higher. Parse time grows linearly with log size; memory does not, apart from the
bounded samples. The investigation's cost depends on the number of evidence records and failure
groups, not on log size.

```bash
python benchmarks/bench_overhead.py --tasks 200000 --repeat 3 --out my-machine.json
pytest -m performance        # budget checks used in CI
```

## Tuning

| Situation | Setting |
|---|---|
| Huge logs, only failures matter | `limits.max_task_samples_per_stage` lower (quantiles get coarser) |
| Many failed attempts and you need all of them | `limits.max_task_failures` higher, or build a task index (`task_index="tasks.db"`) |
| Stop early on very long logs | `limits.max_events`, `limits.investigation_timeout_s`; the incident becomes *partial* |
| Many small logs | Investigate them in parallel processes; investigations share no state |

Live read-only mode adds a handful of REST GET requests per investigation and starts no Spark
jobs. Tracing adds bookkeeping per wrapped transformation and runs no jobs. Executor environment
capture runs one small job, and only with `authorized=True`.
