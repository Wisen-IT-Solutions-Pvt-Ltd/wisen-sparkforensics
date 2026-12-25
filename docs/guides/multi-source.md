# Logs, platforms, correlation and the timeline

```python
from wisen_sparkforensics import ForensicInvestigation

incident = (
    ForensicInvestigation()
    .add_event_log("app.zst")
    .add_log("driver.log", role="driver")
    .add_log("executor-7.stderr")            # the role is guessed from the name when not given
    .add_gc_log("executor-7-gc.log")
    .add_platform_events("k8s-events.json")
    .add_stack_trace(open("trace.txt").read())
    .run()
)
for item in incident.coverage:
    print(item.status, item.source, item.detail)
```

Every `add_*` call is recorded in `incident.coverage`. A missing or unreadable source is marked
*failed* with the reason, and the investigation continues with what it has. The status becomes
*partial*. Pass `strict=True` to raise instead.

## Driver and executor logs

Log4j 1 and 2 layouts (`yy/MM/dd HH:mm:ss LEVEL Logger: message` and ISO timestamps), YARN
container logs, and `stderr`/`stdout` captures are read line by line, gzip included. The parser
keeps:

- lines that match one of the log signals (heartbeats, signals and exit codes, OOM, `hs_err`
  crash files, Python fatal errors, container memory, preemption, decommissioning, disk full,
  connection failures, listener drops, expired tokens and others; see
  [log signals](../reference/failure-kinds.md#log-signals));
- the stack traces that follow them;
- *anchor* lines such as "Running task 3.0 in stage 2.0 (TID 17)".

Anchors tie the log's clock to the event log's clock.

## Platform exports

| Platform | Export | How to get it |
|---|---|---|
| Kubernetes | Events, pod list | `kubectl get events -o json`, `kubectl get pods -o json` |
| YARN | Application report | `yarn application -status <id>` as JSON, or the RM REST API `/ws/v1/cluster/apps/<id>` |
| Databricks | Cluster events | Clusters API `events` |
| EMR | Cluster description | `aws emr describe-cluster` |
| Dataproc | Cluster | `gcloud dataproc clusters describe --format=json` |
| Anything else | JSON or JSON Lines with `time`, `kind`, `message` and optional `executor`, `host`, `exit_code` | Your own tooling |

The format is detected from the content. Each event becomes evidence: OOM kills with exit codes,
evictions, preemptions, node loss, disk pressure, CPU throttling, image pull failures,
unschedulable pods, quota errors. The Databricks, EMR and Dataproc parsers are tested with
documents shaped after the public APIs, not with exports from real clusters.

## Correlation

`CorrelationEngine` links evidence records by shared identifiers (executor id, host, container,
stage, task) and by time within a window. Temporal links are labelled as such: their
`limitations` say that closeness in time is not causation. Causal claims come only from the root
cause engine's registry of known failure chains, and only when the timestamps agree.

## Clocks and the timeline

Every event keeps the clock it was recorded on. Offsets between the driver clock and each
executor or host log are estimated from anchors, such as a task's launch time in the event log
and the matching "Running task" line in the executor log. The offsets are reported with their
spread. Offsets above `clock_skew_tolerance_ms` produce an evidence-quality finding (EVD004).

```python
from wisen_sparkforensics.timeline import critical_path, export_timeline, job_gaps

incident.show_timeline(limit=50)
export_timeline(incident.timeline, "timeline.html")      # also .json, .csv
critical_path(model)       # the chain of stages that determined the run time
job_gaps(model, 60_000)    # idle gaps of at least a minute between jobs
```
