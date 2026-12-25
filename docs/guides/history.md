# History, comparison, anomalies and signatures

## Compare two runs

```python
from wisen_sparkforensics import ExecutionComparator

result = ExecutionComparator().compare("last-good.zst", "today.zst")
print(result.workload_match)
for change in result.significant[:10]:
    print(f"{change.relevance:.2f}  {change.area}: {change.description}")
```

```bash
sparkforensics compare last-good.zst today.zst
```

Either side can be an event log, an incident JSON, a bundle or a saved run summary
(`summarize(model)`). Stages are matched by a normalized name (call site without line numbers,
ids removed). A *workload fingerprint* of the stage structure is compared first. When it
differs, the result warns that the runs may be different applications or code versions, and
the comparison stops unless you pass `allow_different_workloads=True`. Changes are ranked by
relevance, and include:

- duration;
- per-stage time, input, shuffle, spill and GC;
- task failures;
- executor losses;
- configuration;
- Spark, Java and Python versions;
- classpath;
- exception fingerprints.

Pass a baseline to an investigation (`baseline=`) and the regression rules (PERF001, PERF006,
DEP012) use it.

## Configuration drift

```python
from wisen_sparkforensics.drift import compare_configs, deprecated_in

drift = compare_configs(before_conf, after_conf)    # volatile keys (app id, ports, times) are ignored
for c in drift.changed:
    print(c.key, c.before, "->", c.after)
deprecated_in(after_conf, "3.5.1")                   # deprecated keys and their replacements
```

Each changed key is classified by area (memory, shuffle, SQL, dynamic allocation, ...) and by how
likely it is to change behaviour.

## Anomalies over history

```python
from wisen_sparkforensics.anomalies import change_points, detect

detect("duration_s", [610, 598, 605, 620, 601, 597, 612], 1340)   # Anomaly with an explanation, or None
change_points(daily_shuffle_gb)                                     # where the level shifted
```

| Detector | Use |
|---|---|
| Modified z-score (median/MAD) | The default: robust to outliers in the history. A deviation from a constant history is reported with an infinite score, not a division by zero |
| z-score, IQR | Classic alternatives |
| EWMA | Sudden spikes in a series; the spread has a floor so a flat series does not flag noise |
| Change points | Level shifts (binary segmentation on squared error) |
| Seasonal baseline | Compare with the same hour or weekday |
| Isolation Forest | Several metrics at once (`[ml]` extra) |

Detectors need at least `DetectorConfig.min_samples` points (default 5). Changes under 20% are
not reported (`min_relative_change`), so stable metrics do not raise alarms on noise. With
history (`ForensicInvestigation().add_history(summaries)`), PERF005 and PERF008 flag anomalous
duration and failure rate.

## Failure signatures

Every incident gets a signature, built from its cause hypotheses, exception fingerprints and
failure kinds ([Concepts](../concepts.md#signatures)). The signature catalog also matches
incidents against known failure patterns:

```python
from wisen_sparkforensics.signatures import SignatureCatalog

catalog = SignatureCatalog()
catalog.load_yaml("team-signatures.yaml")       # your own definitions
catalog.match_text("ModuleNotFoundError: No module named 'acme_utils'")
```

```yaml
signatures:
  - id: team-missing-wheel
    title: Job wheel not shipped to executors
    category: dependency
    kinds: [python-module-missing]          # any of these failure kinds
    resolution: Add the wheel with --py-files or spark.archives.
```
