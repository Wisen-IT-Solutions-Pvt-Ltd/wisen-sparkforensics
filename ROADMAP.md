# Roadmap

Plans, not promises. The order reflects what would most improve the trustworthiness of the
results.

## Next

- **Spark 3.4 and 3.5 fixtures.** Generate real event logs with the same controlled failures, add
  them to the accuracy evaluation, and run the live tests on those versions in CI.
- **More real-world labels.** Sanitized incidents from contributors, so accuracy is measured on
  more than the project's own fixtures.
- **Managed platforms.** Validate the Databricks, EMR and Dataproc export parsers against real
  exports, and test the live Kubernetes fetcher against a real cluster.
- **Cloud logging fetchers.** Read driver and executor logs directly from CloudWatch, Azure
  Monitor and Cloud Logging, with the same bounds and redaction as files.
- **Spark Connect.** Live investigations through the REST API and event logs when there is no
  SparkContext, tested end to end.

## Later

- Calibration of hypothesis confidence against labelled outcomes, reported as a reliability
  diagram, so the numbers can be read as more than a ranking.
- An incremental mode for very long-running streaming applications (follow a rolling log).
- PDF export tested in CI.
- Dashboard: timeline zoom and side-by-side comparison of two incidents.
- More failure kinds for common connectors: Delta Lake, Iceberg, Hudi, JDBC sources, cloud
  object stores.

## Not planned

- A JVM listener or agent (see ADR-002).
- Automatic remediation. The tool recommends, and people change systems.
- Sandboxing plugins. Python cannot do it reliably, so the trust model is stated instead.
