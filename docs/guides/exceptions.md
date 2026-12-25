# Exceptions and stack traces

```python
from wisen_sparkforensics import ExceptionAnalyzer

result = ExceptionAnalyzer().analyze(open("trace.txt").read())
result.show_cause_chain()
result.show_recommendations()
```

```bash
sparkforensics analyze exception trace.txt
```

## What the parser understands

- Java and Scala traces with `Caused by:`, `Suppressed:` and `... N more` frames.
- Python tracebacks, including chained ones ("During handling of the above exception ...").
- PySpark wrappers: `Py4JJavaError`, `pyspark.errors.exceptions.captured.*`, and the Python worker
  traceback embedded in `PythonException`. Duplicated copies of the same exception are merged.
- Spark error classes (`[UNRESOLVED_COLUMN.WITH_SUGGESTION]`, `[DIVIDE_BY_ZERO]`, ...) and SQLSTATEs.
- Truncated traces, which are flagged so that a missing cause is not mistaken for no cause.

## Failure kinds

The catalog has 89 failure kinds (see [Failure kinds](../reference/failure-kinds.md)). A kind
matches, in order of strength, on:

1. the **error class**,
2. the **exception class**,
3. the **message pattern**, sometimes only inside given classes.

The match basis is reported, because an error-class match is far stronger evidence than a
message match. Generic kinds (for example "Spark job aborted") are dropped when a more specific
kind matched the same failure. Each kind says whether it is *deterministic*. A deterministic
failure, such as a division by zero or a missing column, fails again on retry. A transient one,
such as a connection reset, may not.

## Relevant frame and fingerprint

`result.relevant_frame` is the first frame in your code. Spark, JVM, Py4J and PySpark internals
are skipped. `result.fingerprint` (`fx1:...`) is computed from the exception classes, error
class, normalized message (numbers, ids, paths and quoted values removed) and top frames. The
same failure gets the same fingerprint across runs and hosts, which is what groups incidents in
the knowledge base.

## Inside an investigation

Every task failure, stage failure reason, job failure and log stack trace in the evidence is
parsed and grouped by fingerprint. Rules then see groups with:

- counts;
- partitions and attempts;
- executors and hosts;
- whether the same partition failed on several executors, which points at the data rather than
  the machine.
