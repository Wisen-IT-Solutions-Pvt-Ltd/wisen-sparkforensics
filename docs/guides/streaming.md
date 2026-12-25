# Structured Streaming

```python
from wisen_sparkforensics import StreamingInvestigator

report = StreamingInvestigator().investigate(progress="progress.jsonl")   # or event_log="app.zst"
report.show_bottlenecks()
report.show_failure_hypotheses()
```

```bash
sparkforensics investigate streaming progress.jsonl
```

## Sources of streaming evidence

- **Query progress JSON** (`query.lastProgress`, `query.recentProgress`, or progress written by
  a `StreamingQueryListener`), as one JSON object per line or as a JSON array.
- **Event logs**: `QueryStartedEvent`, `QueryProgressEvent` and `QueryTerminatedEvent` with the
  exception.
- **A live session**: `StreamingInvestigator(spark).investigate(query_id)` reads the active
  query's status and recent progress (read-only).

## What is analyzed

- Batch duration against the trigger interval, and the phase that dominates it (`addBatch`,
  `getBatch`, `latestOffset`, `walCommit`, `queryPlanning`, `commitOffsets`). That phase is the
  bottleneck.
- Input rate against processing rate: a query that keeps falling behind.
- Watermark progress: a watermark stuck for many batches blocks append-mode output and state
  cleanup.
- State store rows and memory growing without bound, and rows dropped by the watermark.
- Kafka sources that are unavailable or whose data expired before it was read, sink write
  failures, checkpoints that are unreadable or incompatible with the query (read from the error,
  never from the checkpoint), repeated restarts, query termination with its exception, and stalls.

Trend rules need enough batches: for example, at least 10 batches before state growth is
reported. A short run is reported as not evaluated rather than as healthy.

Checkpoints are never read or modified.
