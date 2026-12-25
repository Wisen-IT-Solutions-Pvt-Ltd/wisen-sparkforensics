# Troubleshooting

**"N rule(s) not evaluated for lack of: logs, gc, platform ..."**
: This is not an error. Those rules need evidence you did not pass. Add the driver and executor
  logs (`--log`), GC logs (`--gc-log`) or a platform export (`--platform`) to let them run.

**The investigation is *partial*.**
: A source failed or a limit was reached. Check `incident.coverage`: failed sources carry the
  reason. Check `incident.limitations` for the setting that was reached (`limits.*`).

**The investigation is *inconclusive*.**
: Something failed, but no hypothesis reached *possible*. The usual cause is missing evidence:
  executor logs or platform events for lost executors, or an exception the catalog does not
  know. Add evidence, or teach it the exception with a policy rule (`when.message`) or a plugin
  failure kind.

**`OptionalDependencyError: Reading lz4/snappy-compressed event logs needs ... cramjam`**
: `pip install "wisen-sparkforensics[eventlogs]"`.

**`event-log codec 'lzf' is not supported`**
: Decompress the log first, or ask Spark to write zstd (`spark.eventLog.compression.codec=zstd`).

**The event log is *incomplete* (EVD001).**
: The application is still running, crashed before writing `ApplicationEnd`, or the file was
  copied while being written. Investigating it is fine; the timeline ends at the last event.

**Live investigation finds no UI.**
: `spark.ui.enabled=false`, or a Spark Connect session. Pass `event_log_dir=` or
  `history_server=` to `SparkForensics`.

**`UnsupportedOperationException: getSubject is not supported` when PySpark starts.**
: The JDK is newer than your Spark release supports. Use Java 17 or 21 with Spark 4.0. This comes
  from Hadoop's security code, not from this package.

**Windows: `HADOOP_HOME and hadoop.home.dir are unset` / `winutils.exe` errors.**
: Local Spark on Windows needs `winutils.exe`, or the filesystem shim described in
  CONTRIBUTING.md. Offline investigations do not need Spark at all.

**`ConfigurationError: unknown failure kinds [...]` when loading a policy.**
: A `when.exception_kind` or `when.log_signal` name is misspelled. `sparkforensics rules kinds`
  and `sparkforensics rules kinds --signals` list the valid names.

**The dashboard refuses to start on `0.0.0.0`.**
: Remote binding needs `dashboard.allow_remote: true` and a token of at least 16 characters in
  `SPARKFORENSICS_DASHBOARD_TOKEN`.

**`IntegrityError` when opening a bundle.**
: A file in the bundle changed after it was written, or the archive is not a bundle. Do not trust
  its content. Ask for a fresh export.

**Debug output.**
: `sparkforensics -v ...` or `--log-level DEBUG`. Use `--log-json` for structured logs on stderr.
  The rule trace (`incident.rule_trace`) has the status, reason and duration of every rule.
