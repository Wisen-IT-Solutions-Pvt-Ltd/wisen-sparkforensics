# Implementation status

The state of version 0.1.0. **Tested** means automated tests exercise the feature; the evidence
used is named. **Untested** means the code exists but has not been run against the real system it
targets.

## Verified

| Area | How |
|---|---|
| Event-log parsing | 14 real Spark 4.0.5 event logs with controlled failures; plain, lz4, snappy and zstd-rolling codec logs; truncated and malformed input; property-based tests |
| REST API source | A recorded Spark 4.0.5 REST snapshot, through a mock transport |
| Live read-only investigation | Local PySpark 4.0.5 on Java 21. The test checks that no Spark job ran and that configuration was unchanged |
| Live streaming investigation | Local PySpark 4.0.5 with a rate source |
| Pipeline tracing | Local PySpark 4.0.5, including Python UDF detection from the optimized plan |
| Deep mode (data contracts) | Local PySpark 4.0.5 |
| Exception intelligence | Java, Python, Py4J and `PythonException` traces from the real logs and hand-written traces |
| Rule catalog | All 239 rules have a positive scenario, and none fire on healthy runs |
| Root cause engine, classification, signatures | Unit tests, plus the accuracy evaluation over 22 labelled fixtures (14 real, 8 synthetic): top-1 16/16, no forbidden hypotheses, no healthy-run noise |
| Text and GC logs | Representative lines for log4j 1 and 2, YARN logs, JDK 8 and unified GC formats |
| Platform exports | Kubernetes, YARN, Databricks, EMR and Dataproc documents shaped after the public APIs |
| Bundles, redaction, safe I/O | Security tests: traversal, symlinks, ratios, sizes, YAML alias bombs, CSV injection, redaction patterns, fixture leak scan |
| Knowledge base | Lifecycle, migration, search, similarity, retention, backup, import and export |
| Dashboard | API, authentication, binding rules and security headers, through the FastAPI test client |
| Notifications | Senders through mock transports; deduplication, rate limits and quiet hours |
| AI providers | The Anthropic and OpenAI SDK clients against mock transports (request shape, refusal, truncation, validation). No real API calls are made in tests |
| CLI | Every command group through the Typer test runner |
| Examples | All 37 run in the test suite (`pytest -m examples`) |
| Overhead | `benchmarks/bench_overhead.py`; `pytest -m performance` budgets |

Coverage: 91% of `src` with the Spark tests included (measured on Python 3.12, Windows 11).

## Untested

| Area | Status |
|---|---|
| Spark 3.4 and 3.5 | Expected to work (same JsonProtocol); no fixtures yet |
| Managed platforms (Databricks, EMR, Dataproc, Synapse, Fabric) | Export parsers tested with shaped documents only |
| Live Kubernetes fetcher (`fetch_kubernetes`) | Code present behind the `[kubernetes]` extra; not run against a real cluster |
| Spark Connect sessions | Not tested |
| PDF export | Needs WeasyPrint; not tested |
| Python 3.11 and 3.13; Linux and macOS | Covered by the CI matrix, not yet run (no CI run has happened before the first push). Python 3.10 was checked locally: the built wheel installed in a clean environment passes the unit, security and property tests |
| Real AI provider responses | Only mocked |

## Not implemented

- A JVM listener or agent (by design: ADR-002).
- Automatic remediation (by design).
- The lzf event-log codec: decompress such logs first.
- Live fetchers for CloudWatch, Azure Monitor and Cloud Logging: export the logs to files.
