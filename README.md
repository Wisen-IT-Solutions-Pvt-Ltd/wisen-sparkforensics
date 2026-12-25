# wisen-sparkforensics

**Find out why a PySpark job failed, and see the evidence behind the answer.**

wisen-sparkforensics investigates Apache Spark failures after the fact or while the application
is still running. It reads event logs, driver and executor logs, JVM GC logs, Kubernetes and YARN
exports, the Spark REST API, Structured Streaming progress and pasted stack traces. It puts them on
one timeline and runs 239 tested diagnostic rules over them. It then ranks root-cause hypotheses
from *confirmed* down to *insufficient evidence*. Every conclusion lists the evidence records that
support it and any that contradict it. When the evidence does not explain the failure, the
investigation says it is **inconclusive** rather than guessing.

It is read-only by default. It never executes code or SQL found in logs, never unpickles anything,
never changes your Spark session or cluster, and sends nothing anywhere unless you configure a
notification or the optional AI assistant.

[Documentation](https://wisen-it-solutions-pvt-ltd.github.io/wisen-sparkforensics/) ·
[Source code](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics) ·
[Changelog](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/CHANGELOG.md) ·
[Homepage](https://pythontrainingcourses.com "Python training courses by Wisen IT Solutions")

```bash
pip install wisen-sparkforensics             # event logs, logs, stack traces: no PySpark or Java needed
pip install "wisen-sparkforensics[spark]"    # plus live sessions and DataFrame tracing
```

What `sparkforensics investigate eventlog` prints for a real Spark 4.0.5 event log of a job that
divided by zero in an ANSI-mode query (excerpt):

```text
┌─────────────────────────────── wisen-sparkforensics ────────────────────────────────┐
│ divide-by-zero: Division by zero in data (confirmed)                                │
│ incident INC-86372A9F3D6A  |  investigation INV-20261224T194548Z-76afad0a  |        │
│ status complete  |  mode offline                                                    │
│ application divide-by-zero (local-1798136821685)  |  Spark 4.0.5                    │
│ classification: Data quality failure (also: configuration)  |  severity critical    │
│ impact: 1/1 jobs failed; 11 failed task attempts (248 ms of task time wasted)       │
│ failure signature: sig1:a881b791c4d20081                                            │
└─────────────────────────────────────────────────────────────────────────────────────┘
                     Top root-cause hypotheses
┌───┬───────────┬────────────┬──────────────────────────┬──────────┐
│ # │ status    │ confidence │ hypothesis               │ evidence │
├───┼───────────┼────────────┼──────────────────────────┼──────────┤
│ 1 │ confirmed │ 97%        │ Division by zero in data │ 9        │
└───┴───────────┴────────────┴──────────────────────────┴──────────┘
Limitations
  - 59 rule(s) not evaluated for lack of: baseline, env-snapshot, gc, history, logs,
platform, profile, streaming, trace
```

The last line matters as much as the answer. It tells you which checks could not run and what
evidence would let them run.

## What it does

- **Root cause analysis.** Hypotheses are combined from independent findings, each weighted by
  how reliable its evidence is. Contradicting evidence lowers a hypothesis. A cause becomes a
  *contributing factor* or a *symptom* when the timing and the causal model say it is downstream
  of another cause (for example, fetch failures after an executor was killed).
- **Exception intelligence.** Java, Scala, Python, Py4J and `PythonException` traces are unwrapped
  into a cause chain. Spark error classes and SQLSTATEs are recognised, and the first frame of your
  own code is found. A catalog of 89 failure kinds supplies the explanation and fix, and stable
  fingerprints group the same failure across runs.
- **Focused investigations** of one executor, stage, task, memory behaviour or streaming query:
  `ExecutorInvestigator`, `StageInvestigator`, `TaskInvestigator`, `MemoryForensics`,
  `StreamingInvestigator`.
- **Forensic timeline.** Events from every source are placed on one clock (clock offsets between
  hosts are estimated from log anchors), along with the critical path, idle gaps and failure
  propagation. Exports to HTML, JSON and CSV.
- **Bounded parsing of large event logs.** Event logs stream in plain, gzip, zstd, lz4 or snappy
  form, rolling or not. Reservoir samples and top-N lists keep memory flat: parsing 174 MiB of
  events peaked at 11 MiB of Python memory in the benchmark below.
- **History.** Compare a run with a baseline or with a whole history of runs. Detect configuration
  drift, statistical anomalies (robust z-score, IQR, EWMA, change points) and recurring failure
  signatures, and keep incidents in a local SQLite knowledge base with full-text and
  similar-incident search.
- **Evidence management.** Every evidence record has provenance, a reliability level and a SHA-256
  integrity hash, and is marked original or derived. Portable `.sparkforensics` bundles are
  redacted by default and verified when opened.
- **Reports**: console, HTML, Markdown, JSON, plain text and CSV. A local **dashboard**
  (FastAPI, localhost only by default) is included too.
- **Your own rules.** Write Python rules with the `@rule` decorator or declarative YAML policies
  (nothing in YAML is executed). Suppress rules, override severities, define organization
  categories, or ship rules, failure kinds and signatures as plugins.
- **Alerts.** Webhook, Slack, Teams and email senders with deduplication, rate limits and quiet
  hours. Payloads carry summaries, never raw evidence. There are also Prometheus metrics with
  low-cardinality labels and OpenTelemetry spans.
- **Optional AI assistant** (Anthropic Claude or OpenAI-compatible). It is off by default, needs
  explicit authorization per request, and only sees redacted evidence fenced as untrusted input.
  Its notes are kept separate from the evidence and never change a conclusion.

## Quick start

```python
from wisen_sparkforensics import EventLogInvestigator

incident = EventLogInvestigator().investigate(
    "spark-events/application_1735000000000_0042",   # file, rolling-log directory or compressed log
    logs=["driver.log", "executor-7.log"],             # optional: any evidence you have
    gc_logs=["executor-7-gc.log"],
    platform=["yarn-app.json"],                         # or Kubernetes events, Databricks, EMR, Dataproc
)

incident.summary()                 # the panel above
incident.show_root_causes()        # each hypothesis with its supporting and contradicting evidence
incident.show_timeline()
incident.show_recommendations()    # with risk, expected effect, verification and rollback
incident.export("incident.html")   # or .md .json .txt .csv
incident.export_bundle("incident.sparkforensics")   # redacted, integrity-checked, shareable
```

From a running PySpark application (read-only: REST GET requests and the status tracker, no jobs):

```python
from wisen_sparkforensics import SparkForensics

incident = SparkForensics(spark).investigate()   # the current application
```

The same from the command line, and as a CI gate:

```bash
sparkforensics investigate eventlog app.zst --log driver.log --out incident.html
sparkforensics investigate eventlog app.zst --fail-on high      # exit code 10 on a high or critical incident
sparkforensics analyze exception trace.txt                      # explain a pasted stack trace
sparkforensics compare baseline.zst today.zst                   # what changed between two runs
sparkforensics investigate executor --executor-id 7 --event-log app.zst --platform yarn-app.json
sparkforensics rules list --group memory                        # the rule catalog
sparkforensics doctor                                           # installed extras and capabilities
```

The [examples folder](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/tree/main/examples)
has 37 runnable scripts (36 Python, 1 shell). CI runs every one of them against the recorded fixtures.

## How a conclusion is reached

1. **Evidence.** Each source becomes evidence records: what was observed, where (file and line,
   event, REST endpoint), when, on whose clock, and how reliable the source is. Records are
   redacted when collected, so secrets never reach reports, bundles or the knowledge base.
2. **Findings.** Rules turn evidence into findings. A rule declares the evidence it needs. When
   that evidence is missing, the rule is reported as *not evaluated*, never as *passed*.
3. **Hypotheses.** The root cause engine combines findings for each hypothesis. Support from
   independent findings adds up (noisy-OR), weighted by reliability; contradictions subtract.
   Causal links demote a downstream effect, but only when the timestamps agree.
4. **Statuses.** Each hypothesis is *confirmed*, *probable*, *possible*, *contributing factor*,
   *symptom* or *insufficient evidence*. The investigation is *complete*, *partial* (a limit or
   time budget was hit), *inconclusive*, *no incident* or *failed* (no evidence could be read).

## Operating modes

| Mode | What it reads | What it costs | Needs |
|---|---|---|---|
| `offline` (default) | Files you pass: event logs, logs, GC logs, exports, bundles | Local CPU only | Read access to the files |
| `live-read-only` | Spark REST API (UI or History Server), status tracker, streaming status | A few GET requests, no Spark jobs | The SparkSession or the UI URL |
| `instrumented` | DataFrame transformation tracing, streaming listener, executor environment fingerprints | Wrapper bookkeeping; one tiny job for environment capture | `authorized=True` in code |
| `deep` | Bounded data samples: key profiling, data contract validation | Spark jobs over a sample | `authorized=True` and read access to the data |

`sparkforensics modes` prints the full permissions, data scope and limitations of each mode.

## Accuracy and performance

On the 22 labelled cases in the repository (14 real Spark 4.0.5 event logs with controlled
failures, plus 8 synthetic scenarios for failures local mode cannot produce safely, such as YARN
memory kills, preemption and driver death), the top hypothesis was right in all 16 cases that have
an expected one. There were no forbidden hypotheses and no noise on the 4 healthy runs. These
numbers describe this fixture set only: the tool has not been evaluated on production incidents.
See [docs/accuracy.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/docs/accuracy.md),
which CI regenerates and checks.

Overhead, measured with `benchmarks/bench_overhead.py` on one Windows 11 laptop (Python 3.12):
a synthetic event log of 200,000 task events (174 MiB uncompressed) parsed in 9.7 s (18 MiB/s)
with an 11.4 MiB peak of Python memory. The investigation itself took 0.04 s, and the HTML report
0.008 s. Your numbers will differ with hardware and log shape.

## Compatibility

| | Status |
|---|---|
| Python | 3.10 to 3.13. 3.12 and 3.10 were tested locally on Windows; the CI matrix adds 3.11, 3.13, Linux and macOS |
| Spark event logs | Real logs from **Spark 4.0.5** are in the test suite. The parser follows the JsonProtocol of Spark 3.x and 4.x, but no 3.4 or 3.5 logs are tested yet. |
| Live sessions | PySpark 4.0.5 with Java 21, local mode. Spark Connect sessions have no SparkContext: REST and event-log sources still work. |
| Platforms | Kubernetes, YARN, Databricks, EMR and Dataproc **exports** are parsed. They are tested with documents shaped after the platform APIs, not with exports from real clusters. |

The [compatibility page](https://wisen-it-solutions-pvt-ltd.github.io/wisen-sparkforensics/compatibility/)
has the codec and GC-log format matrices.

## Security and privacy

- Inputs are untrusted. Archives are checked for path traversal, symlinks, member counts and
  compression ratio. YAML is loaded safely with alias-bomb and duplicate-key checks. Pickle is
  never used. CSV cells are neutralized against formula injection. HTML reports are autoescaped
  and served with a strict Content Security Policy.
- Redaction happens at collection time and is on by default. It covers credentials in
  configuration and URLs, tokens, keys, emails, card and phone numbers, and SQL literals.
  Redaction is pattern based, so treat output from sensitive systems as confidential anyway.
- The dashboard binds to 127.0.0.1. Binding elsewhere needs both `allow_remote` and an auth token.
- Plugins are ordinary Python code running with your permissions, so they are **not sandboxed**.
  They are only loaded when you ask.

See [SECURITY.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/SECURITY.md)
to report a vulnerability.

## Limitations

- A root cause is a ranked hypothesis backed by evidence, not a proof. Read the evidence, and
  verify a fix by rerunning (`sparkforensics compare`).
- What is not in the evidence cannot be found. Without executor logs or a platform export, an
  executor killed by the OS shows up as "lost", and the tool says it cannot tell why.
- There are no live fetchers for cloud logging services (CloudWatch, Azure Monitor, Cloud Logging)
  yet: export those logs to files. The live Kubernetes fetcher (`[kubernetes]` extra) has not
  been tested against a real cluster; exported `kubectl ... -o json` files are the tested path.
- Spark 3.4 and 3.5 logs, managed platforms and PDF export (WeasyPrint) are not validated yet.

[IMPLEMENTATION_STATUS.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/IMPLEMENTATION_STATUS.md)
lists what is tested, what is untested and what is planned.
The plans are in [ROADMAP.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/ROADMAP.md).

## Development

```bash
git clone https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics
cd wisen-sparkforensics
pip install -e ".[dev,spark]"
ruff check . && ruff format --check . && mypy
pytest                                # unit, security, property and (with PySpark + Java) Spark tests
pytest -m examples                    # run every example script
pytest -m performance                 # overhead budgets
python tools/evaluate_accuracy.py     # regenerate docs/accuracy.md
mkdocs serve                          # documentation
```

Contributions are welcome; see
[CONTRIBUTING.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/CONTRIBUTING.md).

## Who uses it

Wisen IT Solutions uses this package in our
[PySpark Course](https://pythontrainingcourses.com/data-engineering/pyspark-training/ "PySpark Course")
and
[Data Engineering Course](https://pythontrainingcourses.com/data-engineering-training/ "Data Engineering Course")
to teach incident investigation on Spark. Participants break a pipeline on purpose: a skewed key,
an executor out of memory, a missing Python module on the workers, a schema that changed upstream.
Then they work back from the event log and the logs to the cause, and prove the fix by comparing
the rerun with the failed run. The habit we want them to leave with is to ask "what is the
evidence?" before changing a setting.

## Support

For bug reports or feature requests, open an issue on
[GitHub](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/issues).
For other questions, email [info@wisenitsolutions.com](mailto:info@wisenitsolutions.com). Please
include your `wisen-sparkforensics` and Spark versions and, where you can, a redacted bundle
(`incident.export_bundle(...)`) rather than raw logs.

## Authors and license

Kannan Wisen (Kannan Subash) and Gym Prathap,
[Wisen IT Solutions](https://pythontrainingcourses.com "Python training courses by Wisen IT Solutions"), Chennai, India.

Released under the Apache License 2.0. See the `LICENSE` and `NOTICE` files.
