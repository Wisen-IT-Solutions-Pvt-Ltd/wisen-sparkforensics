# Installation

```bash
pip install wisen-sparkforensics
```

The core install reads event logs, text logs, GC logs, platform exports, stack traces and bundles.
It needs neither PySpark nor Java. Python 3.10 to 3.13 is supported.

## Extras

| Extra | Adds | Install |
|---|---|---|
| `spark` | Live sessions, DataFrame tracing, deep mode (PySpark 3.4 or later) | `pip install "wisen-sparkforensics[spark]"` |
| `eventlogs` | lz4 and snappy event-log codecs (`cramjam`); zstd and gzip work without it | `pip install "wisen-sparkforensics[eventlogs]"` |
| `dashboard` | Local web dashboard (FastAPI, Uvicorn) | `pip install "wisen-sparkforensics[dashboard]"` |
| `ml` | Isolation Forest anomaly detection (scikit-learn) | `pip install "wisen-sparkforensics[ml]"` |
| `ai` | Optional AI assistant (Anthropic and OpenAI SDKs) | `pip install "wisen-sparkforensics[ai]"` |
| `observability` | Prometheus metrics, OpenTelemetry spans | `pip install "wisen-sparkforensics[observability]"` |
| `dataframes` | pandas and PyArrow helpers for data contracts | `pip install "wisen-sparkforensics[dataframes]"` |
| `kubernetes` | Live fetcher for Kubernetes events and pods (untested against a real cluster) | `pip install "wisen-sparkforensics[kubernetes]"` |
| `all` | Everything above except `spark` | `pip install "wisen-sparkforensics[all]"` |

!!! note "Why PySpark is an extra"
    Spark distributions (Databricks, EMR, Dataproc, `spark-submit` clusters) ship their own
    PySpark. A pip-installed copy could shadow it with a different version. On those platforms,
    install without `[spark]` and the platform's PySpark is used.

## Check the installation

```bash
sparkforensics version
sparkforensics doctor        # Python, installed extras, PySpark/Java detection, rule count
```

## Java (live and tracing features only)

Live investigations and tracing run inside your PySpark application, so they need the Java version
your Spark release supports: Java 17 or 21 for Spark 4.0, and Java 8, 11 or 17 for Spark 3.4 and 3.5.
A newer JDK can fail when the session starts with
`UnsupportedOperationException: getSubject is not supported`. That comes from Hadoop's
security code, not from this package.
