# Architecture and decisions

## Data flow

```text
sources ──► evidence store ──► rule engine ──► root cause engine ──► incident
(event logs,   (redacted,         (239 rules,      (hypotheses,          (classification,
 logs, GC,      provenance,        requires/skip,   noisy-OR, causal      timeline, signature,
 platform,      SHA-256)           isolation)       registry, timing)     recommendations,
 REST, ...)                                                                reports, bundle, KB)
```

1. **Sources** (`eventlogs`, `sources`) parse inputs into an `ExecutionModel` (application, jobs,
   stage attempts, task failures, executors, environment, SQL, streaming) plus logs, GC logs and
   platform events. Parsing is streaming and bounded.
2. **Evidence** (`evidence`) turns the model and every other source into `Evidence` records.
   Each record is redacted, deduplicated, sealed with a hash and indexed by category, component
   and source.
3. **Analyzers** (`analyzers`, `exception_intelligence`) compute derived views that rules share:
   exception groups, executor removal classes, skew, memory, GC, shuffle, SQL, streaming and
   dependency analyses. They are computed lazily, once per investigation.
4. **Rules** (`rules`) read the context and emit findings. The engine orders rules by priority
   and dependencies, skips rules whose inputs are missing, applies the policy, isolates
   failures, and records a trace with timings.
5. **Root cause** (`rootcause`) combines findings into hypotheses and assigns statuses.
   **Classification**, **remediation**, **signatures**, **correlation**, **timeline** and
   **anomalies** build the rest of the incident.
6. **Outputs** (`reporting`, `evidence.bundle`, `knowledgebase`, `dashboard`, `observability`)
   render, store and send it.

`investigation.ForensicInvestigation` orchestrates these steps under an `InvestigationSession`.
The session holds the time budget and cancellation, and checkpoints each completed stage. The
focused investigators in `forensics.py` are thin wrappers around it.

## Package map

| Package | Responsibility |
|---|---|
| `eventlogs` | Codecs, rolling logs, streaming JSON parser, SQLite task index |
| `sources` | Text logs, GC logs, platform exports, Spark REST client, streaming progress, live session |
| `exception_intelligence` | Trace parser, failure-kind catalog, classification, fingerprints |
| `evidence` | Evidence store, collection from the model, bundles |
| `analyzers` | Shared derived views |
| `rules` | Rule model, context, engine, registry, YAML policies, the built-in catalog |
| `rootcause` | Hypothesis registry (titles, causal links) and the engine |
| `classification`, `remediation`, `signatures`, `correlation`, `timeline`, `anomalies`, `drift`, `comparison` | Incident building blocks |
| `knowledgebase`, `reporting`, `dashboard`, `observability`, `providers`, `plugins`, `integrations` | Outputs and extension points |
| `security` | Redaction and safe I/O (archives, YAML, JSON, size limits) |
| `tracing`, `adapters` | Instrumented mode; the only code that touches PySpark internals |

## Decisions

### ADR-001 Evidence first, with deterministic ids

*Context.* Root-cause tools lose trust when a conclusion cannot be traced to what was observed.
*Decision.* Every finding must cite evidence ids, and every hypothesis lists supporting and
contradicting findings. Evidence ids are hashes of source and key, so the same input produces
the same ids, which keeps reports diffable and tests stable. *Consequence.* Rules cannot emit
free-floating conclusions. A rule with no evidence to cite cites the application record and says
so.

### ADR-002 No JVM component

*Context.* A Spark listener jar would capture more detail, but it must be deployed to every
cluster, and it couples the tool to Spark versions. *Decision.* Read what Spark already
produces: event logs, the REST API, logs and platform exports. Live mode uses public APIs only.
*Consequence.* Details Spark does not record, such as heap contents or per-row errors, are out of
reach. The tool says so instead of guessing.

### ADR-003 Noisy-OR with reliability, contradiction penalty and timed causal links

*Context.* Findings overlap, and evidence differs in quality. *Decision.* Support is
`1 - Π(1 - cᵢ·rᵢ)` over independent findings, where `r` is evidence reliability. Each
contradicting finding multiplies by `1 - 0.6c`. A registry of known causal chains demotes
downstream hypotheses, but only when timestamps agree within the clock-skew tolerance. Status
thresholds are fixed, documented constants. *Consequence.* Confidence is explainable line by line
(`incident.show_root_causes()`), and it is a ranking aid, not a calibrated probability.

### ADR-004 Bounded streaming parsing

*Context.* Event logs reach tens of GiB. *Decision.* Stream lines. Keep counters exact and
distributions as reservoir samples, keep the slowest tasks in top-N heaps, and cap failed-attempt
detail. An optional SQLite task index holds every task when needed. Hot-path accumulators are
plain Python objects, not Pydantic models. *Consequence.* Quantiles are estimates above the
reservoir size. When a limit is reached, the investigation becomes *partial* and names the
setting.

### ADR-005 Redaction at collection time

*Decision.* Redact once, when evidence is created, so that no later component can leak a secret.
Bundles and AI requests apply an additional, stricter pass. *Consequence.* The original values are
not recoverable from the incident. This is intended.

### ADR-006 PySpark is optional

*Decision.* The core install has no PySpark or Java dependency. Platforms that ship their own
PySpark must not get a second copy. *Consequence.* Live features import PySpark lazily, and give a
clear error when it is missing.

### ADR-007 Rules in Python, policies in YAML that is never executed

*Decision.* Built-in and custom rules are Python functions with declarative metadata (`RuleSpec`).
Organization policies are YAML with a closed set of conditions evaluated by fixed code.
*Consequence.* Policy authors cannot run code. Policies that need more logic become Python rules
or plugins, which is the same trust level as installing a package.

### ADR-008 SQLite for the knowledge base

*Decision.* A local file with FTS5 when available and versioned migrations. *Consequence.* There
is no server to run. Sharing happens by file, JSON Lines export or a team-managed location.

### ADR-009 AI is advisory and separate

*Decision.* The assistant is off by default, needs per-request authorization, sees only redacted
evidence fenced as untrusted, returns schema-validated output, and writes to `ai_notes` only.
*Consequence.* Deterministic results never depend on a model, and reports always label
AI-generated text.

### ADR-010 Plugins through entry points, opt-in and not sandboxed

*Decision.* Plugins load only when asked, declare an API version and are isolated from each other
on failure. There is no sandbox: Python cannot provide one cheaply, and claiming one would be
misleading. *Consequence.* The documentation states the trust model plainly.
