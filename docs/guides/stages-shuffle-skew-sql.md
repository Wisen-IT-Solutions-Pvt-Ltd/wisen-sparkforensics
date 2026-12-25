# Stages, tasks, shuffle, skew and SQL

## A stage or a task

```python
from wisen_sparkforensics import StageInvestigator, TaskInvestigator

stage = StageInvestigator("app.zst").investigate(12)
for attempt in stage.data["attempts"]:
    print(attempt)

task = TaskInvestigator(event_log="app.zst").investigate(4711)
print(task.data["attempts_of_partition"])     # the same partition across attempts and executors
```

The task analyzers distinguish:

- **deterministic failures**: the same partition fails on every executor, which points at the
  data or the code;
- **host-bound failures**: one host or executor fails every task it runs;
- **retry storms**;
- **speculative duplicates killed on purpose**, which are not failures;
- **cancellations**.

## Shuffle

Fetch failures are matched to the executors they targeted. A fetch failure aimed at an executor
that had already been removed is a *symptom* of that loss. One against a live executor points to
the network, the external shuffle service or disk. Shuffle rules also cover:

- missing map output;
- long fetch waits and slow shuffle writes;
- corrupt shuffle data;
- connection errors;
- the same shuffle failing repeatedly;
- uneven, too few or too many tiny shuffle partitions;
- dynamic allocation without shuffle preservation (no external shuffle service or shuffle
  tracking).

## Skew

```python
from wisen_sparkforensics.analyzers import analyze_skew
from wisen_sparkforensics.eventlogs import load_event_logs

skew = analyze_skew(load_event_logs("app.zst")[0])
```

Per stage, from the task reservoir:

- max/median ratios of run time, input and shuffle read;
- the Gini coefficient and coefficient of variation;
- the slowest tasks.

A stage counts as skewed only when the effect is large in absolute terms too: by default the
slowest task must take at least 30 s and 4× the median. The analysis also checks whether slow
tasks read more data (skewed data), ran on one executor (a slow machine) or spent their time in
GC. AQE's skew-join handling is recognised from the final plan. Finding
the hot key itself needs data, so it is a deep-mode operation (`authorized=True`).

## SQL

SQL executions are linked to their jobs and stages. Plan operators with their metrics are kept up
to `limits.max_sql_plans`. Rules report:

- failed executions and failed writes;
- the operators a failure happened inside, from task stack traces (for example
  `BatchEvalPython` for a Python UDF);
- broadcast timeouts and broadcast relations too large for the driver;
- Cartesian and nested-loop joins in failing queries, and plans too complex to build;
- join strategies changed by adaptive execution;
- analysis errors: missing tables, unresolved or ambiguous columns, type mismatches, syntax
  errors and unsupported operations.

The SQL
text is redacted: literals are replaced unless `redaction.redact_sql_literals` is off.
