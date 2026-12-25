# Event logs and the REST API

## Where event logs are

Spark writes one when `spark.eventLog.enabled=true`, to `spark.eventLog.dir` (often
`hdfs:///spark-logs`, `s3a://bucket/spark-logs` or a local directory). The History Server reads the
same directory (`spark.history.fs.logDirectory`). Copy the application's log locally, or mount the
directory, and pass the path.

## Forms that are read

| Form | Example | Notes |
|---|---|---|
| Single file | `local-1798136821685`, `application_1735_0042` | Plain JSON Lines |
| Compressed | `.zstd` / `.zst`, `.lz4`, `.snappy`, `.gz` | lz4 and snappy need the `[eventlogs]` extra; Spark's own lz4-java and snappy-java framing is decoded |
| Rolling | `eventlog_v2_<app-id>/events_1_<app-id>.zstd`, ... | Spark 4's default; parts are read in order |
| In progress | `<app-id>.inprogress` | A truncated last line or block is tolerated and reported as *incomplete* |
| Folder | `spark-events/` | Every application in it (`load_event_logs` returns one model per app) |

```python
from wisen_sparkforensics.eventlogs import load_event_logs

model = load_event_logs("spark-events/eventlog_v2_local-1798105895470")[0]
print(model.app.spark_version, len(model.stages), len(model.task_failures))
print(model.diagnostics.model_dump(exclude_defaults=True))   # malformed lines, unknown events, limits hit
```

## Bounded memory

Large logs are streamed. Per stage, the parser keeps exact counters, a reservoir sample of task
metrics for quantiles (`limits.max_task_samples_per_stage`, default 2000) and the slowest tasks
(`limits.max_slow_tasks_per_stage`, 20). Failed task attempts are kept in full detail up to
`limits.max_task_failures` (5000). When a limit is reached, the investigation is marked *partial*
and the limitation names the setting. For task-level queries over every task, build a SQLite
task index: `ForensicInvestigation().add_event_log(path, task_index="tasks.db")`.

## What is extracted

Application, jobs (with SQL execution ids), stage attempts (status, failure reason, failed
partitions, quantiles of run time, GC, spill, shuffle and input), task end reasons
(`ExceptionFailure`, `FetchFailed`, `ExecutorLostFailure`, `TaskKilled`, `TaskCommitDenied`,
`TaskResultLost`, `Resubmitted`), executors (added and removed with reasons, exclusions, peak
metrics), environment (Spark, Hadoop and system properties, all redacted; classpath jars and where
each jar came from), SQL executions with their plan operators and metrics, and Structured
Streaming progress.

## The REST API (UI or History Server)

```python
from wisen_sparkforensics import SparkForensics

incident = SparkForensics(history_server="http://history:18080").investigate("application_1735_0042")
```

```bash
sparkforensics investigate application application_1735_0042 --history-server http://history:18080
```

Only `GET` requests are made: application, environment, jobs, stages, executors, SQL and the task
lists of failed stages. The REST API exposes aggregates rather than every listener event, so
the incident records that limitation. When you have the event log, prefer it.

From a live session, `SparkForensics(spark)` picks the best source available, in this order:

1. the application's event log, if you pass `event_log_dir=`;
2. the session's own UI (`spark.sparkContext.uiWebUrl`);
3. a History Server (`history_server=`);
4. the status-tracker snapshot, which has no task detail. The incident records this limitation.
