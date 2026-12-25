# Case studies

Five investigations from the repository's fixtures, with the numbers the tool reported. Two use
real Spark 4.0.5 event logs; three use synthetic scenarios (labelled as such), because local mode
cannot produce YARN kills or GC-driven executor loss safely. Each case links to the files, so you
can rerun it.

## 1. A container killed for memory, with fetch failures as fallout (synthetic)

`tests/fixtures/synthetic/container-memory-kill`: an event log plus a YARN application report.

```text
confirmed            0.99  Executor containers exceeded their memory limit
probable             0.70  External shuffle service failed
symptom              0.90  Executors were lost (cause not recorded)
symptom              0.90  Shuffle fetches failed after executors were lost
impact: 2 executor(s) lost; 3 failed task attempts (80.5 s of task time wasted)
```

How it got there:

- YARN reported exit code -104, "Container killed for exceeding memory limits" (INFRA001, 0.95).
- The event log's `ExecutorLostFailure` reasons said the same (MEM004).
- The executor's peak process RSS, 9.3 GiB, was above the estimated container size of 9.0 GiB:
  8 GiB heap plus 1 GiB overhead (MEM007).
- The fetch failures targeted executor 2 *after* it was removed (SHF001), so the causal registry
  demoted them to a symptom.

The recommendation is to raise `spark.executor.memoryOverhead` (or reduce off-heap and Python
memory), not the heap. A heap OOM was explicitly checked, and it is absent from the hypotheses.

## 2. GC pressure behind a heartbeat timeout (synthetic)

`tests/fixtures/synthetic/heartbeat-gc`: an event log, the driver log, and executor 3's GC log.

```text
probable             0.99  JVM garbage collection pressure
probable             0.72  Executor spent nearly all time in GC
possible             0.60  Failures concentrated on one host
contributing-factor  0.29  Executor JVM heap exhausted
impact: 1 executor(s) lost; 3 failed task attempts (7.5 min of task time wasted)
```

The driver log shows the executor removed after missed heartbeats (EXEC002). Without the GC log,
that is where the investigation stops. The GC log adds:

- six full GCs in a row reclaiming under 10% (GC004);
- a 25 s pause in the 32.5 s before the removal (GC006);
- GC at 54% of task time (GC001).

The heartbeat timeout is a symptom. The heap is a contributing factor, because there was no
`OutOfMemoryError`.

## 3. Two Guava versions on the classpath (synthetic)

`tests/fixtures/synthetic/retry-storm-dependency`: 32 task attempts failed within 4.6 s with
`NoSuchMethodError`.

```text
confirmed            0.93  Incompatible library versions on the classpath
probable             0.75  Several versions of the same jar   (guava 14.0.1, 32.1.3-jre)
contributing-factor  0.40  The same partitions fail on every attempt
```

The retries could never succeed: partition 0 failed 4 times on 3 executors with the same
exception (TASK002). The fix is to remove or shade the older Guava. Raising
`spark.task.maxFailures` would only make the job fail more slowly. The Guava conflict counts
because one of the jars was added by the user. Several versions of one artifact shipped inside
the Spark distribution itself are not reported.

## 4. A Python UDF that raises (real Spark 4.0.5 log)

`tests/fixtures/eventlogs/4.0.5/udf-failure.jsonl.gz`.

```text
probable  0.86  A user-defined function failed
symptom   0.95  SQL executions failed / Stage aborted after repeated task failures / Jobs failed
impact: 1/2 jobs failed; 4 failed task attempts (5.2 s of task time wasted)
```

APP002 found the `ValueError: invalid literal for int()` raised in Python code, 7 times. SQL015
located it inside `BatchEvalPython`, the operator that runs Python UDFs. Its signature shares the cause
(`udf-exception`) and failure kind (`user-python-error`) with `transient-retry.jsonl.gz`, an
earlier UDF failure in the same fixture set, but not the exception fingerprint: the message and
frames differ. With a knowledge base, the investigation lists that run as a similar incident, not
an identical one (score 0.50).

## 5. Inconclusive on purpose (synthetic)

`tests/fixtures/synthetic/unknown-failure`: a job failed with an exception the catalog does not
know (`com.acme.Opaque: code 7`). There are no logs and no platform data.

```text
status: inconclusive
symptom  0.95  Stage aborted after repeated task failures
symptom  0.95  Jobs failed
```

The tool does not promote a symptom to a cause, and it does not invent one. Its limitations line
lists the evidence that was missing: logs, GC logs and platform data among others. What would
settle it is executor logs, platform events, or a policy rule or plugin failure kind that
explains `com.acme.Opaque`.
