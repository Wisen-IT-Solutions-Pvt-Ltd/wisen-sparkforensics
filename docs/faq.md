# FAQ

**Does it need PySpark or a cluster?**
: No, not for offline investigations: event logs, logs, GC logs, exports and stack traces. PySpark
  is needed only for live sessions, tracing and deep mode.

**Will it slow down or change my Spark application?**
: Offline: it never touches the application. Live read-only: a few REST GET requests, no jobs, no
  configuration changes. Tracing and deep mode change behaviour only when you opt in with
  `authorized=True`.

**How is this different from the Spark UI or the History Server?**
: The UI shows what happened. This tool combines the event log with logs, GC logs and platform
  events, applies 239 diagnostic rules, and ranks causes with the evidence for and against each.
  It also says when it cannot tell.

**How is it different from wisen-sparkoptimizer?**
: The optimizer answers why a job is *slow* and what to tune. This package answers why a job
  *failed* or misbehaved. They exchange a small JSON interchange
  ([guide](guides/sparkoptimizer.md)).

**Can I trust the confidence numbers?**
: As a ranking with a visible derivation, yes. As probabilities, no; see [Limitations](limitations.md).

**Is my data sent anywhere?**
: Only if you configure notifications or the AI assistant. Both are off by default, and both send
  redacted summaries or evidence. There is no telemetry.

**Can it read logs straight from S3, HDFS or ADLS?**
: Pass a local path, or a path that a mounted filesystem exposes. Copying the one application's log
  locally is usually fastest. For logs kept in CloudWatch, Azure Monitor or Cloud Logging, export
  them to text files first and pass them as logs. There are no live fetchers for those services
  yet.

**How do I add a rule for our own failure?**
: For a known exception or message, a YAML policy rule. For logic, a Python rule with `@rule`. To
  share it, a plugin. See [Rules, policies and plugins](guides/rules-policies-plugins.md).

**Which Spark versions are supported?**
: Spark 4.0.5 is tested with real logs and a live session. 3.4 and 3.5 are expected to work but
  are not tested yet; see [Compatibility](compatibility.md).

**Where can I learn to investigate Spark failures myself?**
: Wisen IT Solutions teaches it in the
  [PySpark Course](https://pythontrainingcourses.com/data-engineering/pyspark-training/ "PySpark Course") and the
  [Data Engineering Course](https://pythontrainingcourses.com/data-engineering-training/ "Data Engineering Course").
