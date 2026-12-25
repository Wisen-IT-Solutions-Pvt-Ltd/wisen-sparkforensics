# Compatibility

This page separates what was **tested** from what is **expected to work**. Nothing in the second
column has been verified.

## Python and Spark

| | Tested | Expected to work, not tested |
|---|---|---|
| Python | 3.12 (full suite, with Spark) and 3.10 (wheel in a clean environment; unit, security and property tests), both on Windows | 3.11 and 3.13, Linux and macOS: the CI matrix runs them |
| Event logs | Spark 4.0.5: 14 real logs with controlled failures, and plain, lz4, snappy and zstd-rolling codec logs | Spark 3.4 and 3.5, which use the same JsonProtocol; fields added in 4.x are optional in the parser |
| REST API | A recorded Spark 4.0.5 snapshot (application, environment, jobs, stages, executors, SQL, task lists) | History Server 3.4 and later |
| Live sessions | PySpark 4.0.5, local mode, Java 21, classic (non-Connect) sessions | PySpark 3.4 and 3.5 with Java 17 |
| Spark Connect | Not tested | REST and event-log sources only (no SparkContext or status tracker) |

## Event-log codecs

| Codec | Spark setting | Decoder | Tested with |
|---|---|---|---|
| none | `spark.eventLog.compress=false` | built in | Spark 4.0.5 logs |
| zstd | Spark 4 default when compression is on | `zstandard` (core dependency below Python 3.14), `compression.zstd` on 3.14 | Spark 4.0.5 rolling log |
| lz4 | Spark 3.x default | lz4-java block framing via `cramjam` (`[eventlogs]`) | Spark 4.0.5 log |
| snappy | `spark.io.compression.codec=snappy` | snappy-java framing via `cramjam` | Spark 4.0.5 log |
| gzip | not written by Spark; common for archived logs | built in | test fixtures |
| lzf | `lzf` | not supported: decompress the log first | |

Truncated final blocks of in-progress logs are tolerated for every codec.

## GC logs

The parser was tested against representative lines written from the documented formats. It has
not been run against logs captured from every JDK and collector combination.

| JDK | Format | Collectors recognised |
|---|---|---|
| 8 | `-XX:+PrintGCDetails`, with or without `-XX:+PrintGCDateStamps` | Parallel, Serial, CMS, G1 |
| 11, 17, 21 | Unified logging `-Xlog:gc*` with `time`, `uptime` or both decorators | G1, Parallel, Serial, ZGC, Shenandoah |

Uptime-only logs have no wall-clock time. Their events are placed on the timeline only when the
JVM start time is known. Unmatched lines are counted (`unmatched_lines`), never guessed.

## Platforms

| Platform | Input | Status |
|---|---|---|
| Local, standalone | Event logs, logs | Tested (local mode) |
| YARN | Application report JSON, container logs | Parser tested with documents shaped after the ResourceManager API |
| Kubernetes | `kubectl get events/pods -o json` | Parser tested with documents shaped after the Kubernetes API |
| Databricks | Clusters API events | Parser tested with documents shaped after the public API; not validated on a workspace |
| EMR | `describe-cluster` | Same |
| Dataproc | `clusters describe` | Same |
| Kubernetes live fetcher | `PlatformEvidence().fetch_kubernetes(namespace)`, `[kubernetes]` extra | Not tested against a real cluster |
| Cloud logging (CloudWatch, Azure Monitor, Cloud Logging) | Exported log files, read like any driver or executor log | No live fetchers yet; see the roadmap |

## Operating systems

The core is pure Python. Local Spark on Windows needs either `winutils.exe` or a filesystem shim
(see CONTRIBUTING.md). That is a Hadoop requirement, not one of this package.
