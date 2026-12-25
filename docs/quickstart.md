# Quick start

## 1. Investigate an event log

Spark writes an event log when `spark.eventLog.enabled=true`; the path is in
`spark.eventLog.dir`. Point the investigator at the file, a rolling-log directory
(`eventlog_v2_*`) or a compressed log (`.zst`, `.lz4`, `.snappy`, `.gz`).

```python
from wisen_sparkforensics import EventLogInvestigator

incident = EventLogInvestigator().investigate("spark-events/local-1798136821685")
incident.summary()
```

```bash
sparkforensics investigate eventlog spark-events/local-1798136821685
```

Read the summary top to bottom:

- **title and status**: the top hypothesis and its status (*confirmed*, *probable*, ...), or
  *no failure observed*, or *inconclusive*.
- **classification and impact**: the failure category, its severity, and what failed: jobs,
  stages, task attempts, lost executors, stopped streams.
- **Top root-cause hypotheses**: confidence and the number of evidence records behind each one.
- **Limitations**: rules that could not run, and the evidence they need.

## 2. Look at the evidence

```python
incident.show_root_causes()       # supporting and contradicting evidence per hypothesis
incident.show_evidence(limit=20)  # evidence records with source, time and reliability
incident.show_timeline(limit=40)  # what happened, in order, on one clock
incident.show_recommendations()   # what to change, its risk, and how to verify it
```

Every evidence id (`EV-...`) in a finding can be opened with `incident.get_evidence(id)`.

## 3. Add the evidence you have

```python
incident = EventLogInvestigator().investigate(
    "app.zst",
    logs=["driver.log", "executor-7.stderr"],   # driver and executor logs
    gc_logs=["executor-7-gc.log"],               # -Xlog:gc* or JDK 8 GC logs
    platform=["k8s-events.json"],                # kubectl get events -o json, YARN app report, ...
    baseline="last-good-run.zst",                # compare with a run that worked
)
```

Each source is recorded in `incident.coverage` as *collected*, *failed* or *unavailable*. A file
that cannot be read is reported there; it does not stop the investigation.

## 4. Share it

```python
incident.export("incident.html")                       # self-contained report
incident.export_bundle("incident.sparkforensics")      # redacted, integrity-checked bundle
```

```bash
sparkforensics bundle inspect incident.sparkforensics  # verifies hashes before showing anything
sparkforensics report generate incident.sparkforensics --out report.md
```

## 5. Use it in CI

```bash
sparkforensics investigate eventlog "$EVENT_LOG" --fail-on high --out incident.json
```

The command exits with code `10` when the incident is high or critical. The JSON report can be
stored as a build artifact or added to a knowledge base (`--kb incidents.db`).

## Next

- [Concepts](concepts.md): evidence, findings, hypotheses and statuses.
- [Examples](examples.md): 37 runnable scripts.
- [Command line](reference/cli.md): every command and option.
