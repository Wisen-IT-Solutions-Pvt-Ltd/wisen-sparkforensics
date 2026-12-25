# Concepts

## Evidence

An **evidence record** is one observation: a task that failed with an exception, an executor
removal, a log line, a GC pause, a Kubernetes event, a configuration value. Each record has:

| Field | Meaning |
|---|---|
| `id` | Deterministic (`EV-` plus a hash of source and key), so the same input gives the same ids |
| `source_type`, `source_location` | Where it came from: event log, log file and line, REST endpoint, export |
| `event_time_ms`, `clock` | When, and on whose clock (`driver`, `executor:7`, `host:node-3`, `platform`) |
| `reliability` | `authoritative` (Spark's own record), `high`, `medium` or `low` (heuristic) |
| `origin` | `original` (read from a source) or `derived` (computed, with `derived_from` links) |
| `integrity_hash` | SHA-256 of the content, checked when a bundle is opened |

Records are redacted when they are collected, so secrets never reach the store.

## Findings

A **rule** reads evidence and produces **findings**. A rule declares the inputs it needs
(`events`, `exceptions`, `logs`, `gc`, `platform`, `baseline` and so on). When an input is
missing, the rule trace says *skipped: missing evidence*. It never says *passed*. A finding has a
role:

- `cause` supports a root-cause hypothesis;
- `contributing` adds weight but is not a cause on its own (for example, an artifact present in two
  versions on the classpath);
- `symptom` describes downstream damage (jobs failed, stages aborted);
- `contradicts` argues against a hypothesis (for example, an executor removed on request is
  evidence *against* "the executor crashed");
- `observation` is context only.

## Hypotheses and confidence

The root cause engine groups findings by hypothesis.

- **Support** combines independent findings with a noisy-OR, `1 - Π(1 - cᵢ·rᵢ)`, where `c` is the
  finding's confidence and `r` its evidence reliability. Two independent 0.6 findings give 0.84;
  repeating the same finding does not add up.
- **Contradictions** lower confidence: `x · (1 - 0.6·c)` for a contradicting finding of
  confidence `c`.
- **Causal links** come from a registry of known Spark failure chains (GC pressure → missed
  heartbeats → executor loss → fetch failures). A downstream hypothesis is demoted to
  *contributing factor* or *symptom*, but only when its evidence comes after the cause's.

| Status | Meaning |
|---|---|
| confirmed | Authoritative evidence of the cause itself (for example, the platform reports an OOM kill with exit code 137) |
| probable | Strong, consistent evidence |
| possible | Some evidence; check the alternatives |
| contributing factor | Real, but explained by or secondary to another cause |
| symptom | A consequence, not a cause |
| insufficient evidence | Below the reporting threshold |

The **investigation status** is *complete*, *partial* (a source failed, or a limit or time budget
was reached), *inconclusive* (something failed and no hypothesis reached *possible*),
*no incident*, *cancelled* or *failed* (no evidence could be read).

## Classification

The incident gets a category (memory, executor, shuffle, data quality, dependency, ...), a
severity based on impact (failed jobs, lost executors, stopped streams, wasted task time) and,
when a knowledge base is given, recurrence. Cancelled jobs do not count as failures.
Organizations can add their own categories (`ForensicsConfig.custom_categories`).

## Signatures

A **failure signature** is a hash of the incident's cause hypotheses, exception fingerprints and
failure kinds. Contributing factors are left out. Signatures contain no stack-trace text, data
values or identifiers, so they can be stored and shared. Similar incidents are found by Jaccard
similarity of the signature tokens. A run with nothing to fingerprint (a healthy run) has no
signature.
