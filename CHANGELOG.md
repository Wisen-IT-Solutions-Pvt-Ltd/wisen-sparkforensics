# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - unreleased

First release.

### Added

- Investigations from Spark event logs (plain, gzip, zstd, lz4, snappy; rolling and in-progress),
  with bounded-memory streaming parsing and an optional SQLite task index.
- Evidence from driver and executor logs, JVM GC logs (JDK 8 and unified logging), Kubernetes,
  YARN, Databricks, EMR and Dataproc exports, the Spark REST API, Structured Streaming progress
  and pasted stack traces.
- Evidence store with provenance, reliability, original and derived records, and SHA-256 integrity
  hashes. Portable `.sparkforensics` bundles, redacted and verified.
- Exception intelligence:
    - Java, Python, Py4J and `PythonException` parsing;
    - Spark error classes and SQLSTATEs;
    - 89 failure kinds;
    - stable fingerprints.
- 239 diagnostic rules across application code, configuration, data quality, skew, dependencies,
  driver, evidence quality, executors, GC, infrastructure, memory, network, performance,
  permissions, serialization, shuffle, SQL, stages, storage, streaming, tasks and tracing.
- Root cause engine:
    - noisy-OR support weighted by reliability;
    - contradiction penalties;
    - a causal registry applied only when timing agrees;
    - hypothesis statuses from confirmed to insufficient evidence;
    - inconclusive investigations.
- Classification with custom categories. Remediation with risk, expected effect, verification
  and rollback.
- Forensic timeline with clock-offset estimation, critical path, job gaps and failure propagation.
  Correlation by identifiers and time.
- Run comparison with workload fingerprints, configuration drift, anomaly detection (modified
  z-score, z-score, IQR, EWMA, change points, seasonal baselines, Isolation Forest) and failure
  signatures.
- SQLite incident knowledge base with full-text and similar-incident search, annotations,
  resolutions, retention, backup and JSON Lines import and export.
- Focused investigators for executors, stages, tasks, memory and streaming queries. Live
  read-only investigations of a running SparkSession.
- Instrumented mode: DataFrame pipeline tracing that localizes failed actions, and executor
  environment capture. Deep mode: data contracts and key profiling, which need explicit
  authorization.
- Reports in console, HTML, Markdown, JSON, text and CSV. A local FastAPI dashboard.
- YAML policies (suppression, severities, parameters, environments, declarative rules), Python
  rules, and entry-point plugins.
- Notifications (webhook, Slack, Teams, email) with deduplication, rate limits and quiet hours.
  Prometheus metrics and OpenTelemetry spans.
- Optional AI assistant (Anthropic, OpenAI and OpenAI-compatible providers, plugin providers):
  off by default, authorized per request, redacted and fenced input, schema-validated output.
- Interchange with wisen-sparkoptimizer.
- `sparkforensics` command line, 37 examples, MkDocs documentation, an accuracy evaluation over
  22 labelled fixtures, and an overhead benchmark.
