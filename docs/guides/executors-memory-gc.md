# Executors, memory and GC

## Why was an executor lost?

```python
from wisen_sparkforensics import ExecutorInvestigator

report = ExecutorInvestigator("app.zst").investigate("7", logs=["executor-7.stderr"], platform=["yarn-app.json"])
report.summary()
print(report.data["removal_kind"], report.data["removal_expected"], report.data["removal_basis"])
```

The removal reason in the event log is classified as one of the following:

- decommissioned;
- killed by the driver (expected under dynamic allocation);
- removed while the application was shutting down;
- heartbeat timeout;
- container memory kill (YARN -104, exit 137 with a memory message);
- node lost;
- disks failed;
- Spark's OOM exit (exit code 52);
- SIGKILL or SIGTERM;
- crashed;
- killed after exclusion;
- disassociated;
- Python worker failure;
- unknown, when no recognisable reason was recorded.

Decommissioning, dynamic-allocation removals and shutdown are *expected* removals: they are not
counted as failures, and they argue against crash hypotheses. The reason the platform gives is matched to
the executor by id, host or container id, and by time.

## Out of memory: which memory?

| Evidence | Points to |
|---|---|
| `java.lang.OutOfMemoryError: Java heap space` in a task | Executor heap |
| Container killed for exceeding memory limits, exit 137 / -104, `OOMKilled` | Off-heap and overhead (`spark.executor.memoryOverhead`), Python workers, native memory |
| `GC overhead limit exceeded`, consecutive full GCs reclaiming little | Heap pressure before an OOM |
| OOM in the driver, `spark.driver.maxResultSize` exceeded, large `collect()` | Driver memory |
| Python worker killed, `MemoryError` | Python worker memory (`spark.executor.pyspark.memory`) |

`MemoryForensics` collects spill, peak execution memory, executor peak metrics (JVM heap and
off-heap, process RSS, Python RSS) and GC logs into one report:

```python
from wisen_sparkforensics import MemoryForensics

rep = MemoryForensics().analyze(event_log="app.zst", gc_log=["executor-3-gc.log"])
print(rep.data["memory"], rep.data["heap_timeline"][:5])
```

## GC logs

Enable them with `-Xlog:gc*:file=gc.log:time,uptime` (JDK 11+) in
`spark.executor.extraJavaOptions`, or with `-XX:+PrintGCDetails -XX:+PrintGCDateStamps` on JDK 8.

```python
from wisen_sparkforensics.analyzers import analyze_gc_log
from wisen_sparkforensics.sources import GCLogParser

gc = GCLogParser().parse_file("executor-3-gc.log")
print(analyze_gc_log(gc).to_dict())   # collector, pauses, full GCs, longest pauses, GC time fraction
```

The GC rules look for:

- GC time as a fraction of task time;
- long pauses;
- frequent full GCs, and runs of them that reclaim under 10% (thrashing);
- a heap that stays full after full GC;
- G1 humongous allocations and evacuation failures;
- concurrent collectors that could not keep up (allocation stalls, degenerated cycles);
- a pause long enough to explain a missed heartbeat just before the executor was removed.

Lines that match no known format are counted, not guessed. The
[compatibility page](../compatibility.md#gc-logs) has the format matrix.
