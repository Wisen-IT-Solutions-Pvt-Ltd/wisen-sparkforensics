# wisen-sparkforensics

**Find out why a PySpark job failed, and see the evidence behind the answer.**

wisen-sparkforensics investigates Apache Spark failures from event logs, driver and executor logs,
JVM GC logs, Kubernetes and YARN exports, the Spark REST API, Structured Streaming progress and
pasted stack traces. It puts everything on one timeline and runs 239 diagnostic rules. It then
ranks root-cause hypotheses, and every hypothesis lists the evidence for and against it. When
nothing explains the failure, the investigation is marked **inconclusive**.

```python
from wisen_sparkforensics import EventLogInvestigator

incident = EventLogInvestigator().investigate("spark-events/app-20261224-0042.zst", logs=["driver.log"])
incident.summary()
incident.show_root_causes()
incident.export("incident.html")
```

<div class="grid cards" markdown>

- **New here?** Start with [Installation](installation.md) and the [Quick start](quickstart.md),
  then read [Concepts](concepts.md) to see how a conclusion is reached.
- **Investigating something now?** Pick the guide for your evidence:
  [event logs](guides/eventlogs.md), [a stack trace](guides/exceptions.md),
  [a lost executor or OOM](guides/executors-memory-gc.md), [a slow or skewed stage](guides/stages-shuffle-skew-sql.md),
  [a streaming query](guides/streaming.md).
- **Running it in production?** Read [Security and privacy](security.md), the
  [operating modes](modes.md) and the [limitations](limitations.md).
- **Extending it?** See [rules, policies and plugins](guides/rules-policies-plugins.md) and the
  [rule catalog](reference/rules.md).

</div>

## Principles

- **Evidence first.** No conclusion without evidence records you can open, each with its source,
  time, clock and reliability.
- **Honest about gaps.** A rule that lacks its evidence is *not evaluated*, never *passed*. Every
  report lists the sources that were missing or failed, and the limits that were reached.
- **Read-only by default.** Offline and live read-only modes never start Spark jobs or change
  configuration. Tracing and data sampling need explicit authorization in code.
- **Safe with hostile input.** Logs and archives are untrusted: nothing in them is executed or
  unpickled, and archives are checked for traversal and compression bombs.
- **Private by default.** Secrets are redacted when collected. Nothing leaves the machine unless
  you configure a notification or the AI assistant.

## Who uses it

Wisen IT Solutions uses this package in the
[PySpark Course](https://pythontrainingcourses.com/data-engineering/pyspark-training/ "PySpark Course") and the
[Data Engineering Course](https://pythontrainingcourses.com/data-engineering-training/ "Data Engineering Course")
to teach incident investigation on Spark: participants break pipelines on purpose, trace the
failure back through the evidence, and prove the fix by comparing runs.
More courses are on the [homepage](https://pythontrainingcourses.com "Python training courses by Wisen IT Solutions").
