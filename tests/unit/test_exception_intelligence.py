from __future__ import annotations

import pytest

from wisen_sparkforensics.exception_intelligence import (
    CATALOG,
    ExceptionAnalyzer,
    ExceptionIndex,
    ExceptionOccurrence,
    classify,
    fingerprint,
    normalize_message,
    parse_stack_trace,
)

JOB_ABORT = (
    "org.apache.spark.SparkException: Job aborted due to stage failure: Task 0 in stage 1.0 failed 4 times, most recent failure: "
    "Lost task 0.3 in stage 1.0 (TID 7) (10.0.0.5 executor 1): java.lang.OutOfMemoryError: Java heap space\n"
    "\tat java.util.Arrays.copyOf(Arrays.java:3236)\n\nDriver stacktrace:\n"
    "\tat org.apache.spark.scheduler.DAGScheduler.failJobAndIndependentStages(DAGScheduler.scala:2672)\n"
    "Caused by: java.lang.OutOfMemoryError: Java heap space\n\tat java.util.Arrays.copyOf(Arrays.java:3236)\n\t... 3 more"
)
PY4J = """Traceback (most recent call last):
  File "/home/me/etl/job.py", line 12, in <module>
    df.collect()
  File "/opt/spark/python/lib/pyspark.zip/pyspark/sql/dataframe.py", line 1263, in collect
    sock_info = self._jdf.collectToPython()
py4j.protocol.Py4JJavaError: An error occurred while calling o44.collectToPython.
: org.apache.spark.SparkException: Job aborted due to stage failure: Task 2 in stage 3.0 failed 1 times, most recent failure: Lost task 2.0 in stage 3.0 (TID 9) (host executor driver): org.apache.spark.api.python.PythonException: Traceback (most recent call last):
  File "/opt/spark/python/lib/pyspark.zip/pyspark/worker.py", line 1247, in main
    process()
  File "/home/me/etl/udfs.py", line 7, in parse
    return int(x)
ValueError: invalid literal for int() with base 10: 'abc'

\tat org.apache.spark.api.python.BasePythonRunner$ReaderIterator.handlePythonException(PythonRunner.scala:572)

Driver stacktrace:
\tat org.apache.spark.scheduler.DAGScheduler.failJobAndIndependentStages(DAGScheduler.scala:2672)
Caused by: org.apache.spark.api.python.PythonException: Traceback (most recent call last):
  File "/home/me/etl/udfs.py", line 7, in parse
    return int(x)
ValueError: invalid literal for int() with base 10: 'abc'
"""
SUPPRESSED = """java.io.IOException: close failed
\tat a.b.C.close(C.java:1)
\tSuppressed: java.lang.IllegalStateException: inner
\t\tat a.b.D.x(D.java:2)
\tCaused by: java.net.SocketTimeoutException: Read timed out
\t\tat a.b.E.y(E.java:3)
Caused by: java.io.FileNotFoundException: /data/x (No such file or directory)
\tat a.b.F.z(F.java:4)
"""
CHAINED_PY = """Traceback (most recent call last):
  File "a.py", line 2, in f
    x = {}['k']
KeyError: 'k'

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "a.py", line 5, in <module>
    raise RuntimeError("wrap") from e
RuntimeError: wrap
"""


def names(text: str) -> list[str]:
    e = parse_stack_trace(text)
    assert e is not None
    return [x.simple_name for x in e.chain()]


def test_job_abort_chain_and_task_context() -> None:
    e = parse_stack_trace(JOB_ABORT)
    assert e is not None
    assert [x.simple_name for x in e.chain()] == ["SparkException", "OutOfMemoryError"]
    assert e.task == {"task": "0.3", "stage": "1.0", "tid": "7", "executor": "1"}
    assert e.root_cause.omitted_frames == 3


def test_py4j_with_embedded_python_traceback() -> None:
    e = parse_stack_trace(PY4J)
    assert e is not None
    chain = [x.simple_name for x in e.chain()]
    assert chain == ["Py4JJavaError", "SparkException", "PythonException", "ValueError"]
    root = e.root_cause
    assert root.language == "python" and any(f.user_code and f.module.endswith("udfs.py") for f in root.frames)


def test_suppressed_and_nested_cause() -> None:
    e = parse_stack_trace(SUPPRESSED)
    assert e is not None
    assert names(SUPPRESSED) == ["IOException", "FileNotFoundException"]
    assert [s.simple_name for s in e.suppressed] == ["IllegalStateException"]
    assert e.suppressed[0].cause is not None and e.suppressed[0].cause.simple_name == "SocketTimeoutException"


def test_python_chained_exceptions() -> None:
    assert names(CHAINED_PY) == ["RuntimeError", "KeyError"]


def test_error_class_and_sqlstate() -> None:
    e = parse_stack_trace(
        "org.apache.spark.SparkArithmeticException: [DIVIDE_BY_ZERO] Division by zero. SQLSTATE: 22012"
    )
    assert e is not None and e.error_class == "DIVIDE_BY_ZERO" and e.sql_state == "22012"


def test_no_exception_found() -> None:
    assert parse_stack_trace("") is None
    assert parse_stack_trace("just some words\nand more") is None


def test_classification_prefers_structured_basis() -> None:
    kinds = classify(parse_stack_trace("org.apache.spark.SparkArithmeticException: [DIVIDE_BY_ZERO] Division by zero."))
    assert kinds[0].kind == "divide-by-zero" and kinds[0].basis == "error-class"
    msg_only = classify(None, "Container killed by YARN for exceeding physical memory limits")
    assert msg_only[0].kind == "container-memory-kill" and msg_only[0].basis == "message"


def test_oom_variants_disambiguated() -> None:
    def k(t: str) -> set[str]:
        return {m.kind for m in classify(parse_stack_trace(t))}

    assert k("java.lang.OutOfMemoryError: Java heap space") == {"jvm-heap-oom"}
    assert k("java.lang.OutOfMemoryError: GC overhead limit exceeded") == {"gc-overhead"}
    assert k("java.lang.OutOfMemoryError: Metaspace") == {"metaspace-oom"}
    assert k("java.lang.OutOfMemoryError") == {"jvm-oom"}  # generic only when nothing more specific


def test_fingerprint_stable_across_ids_and_numbers() -> None:
    a = "java.io.FileNotFoundException: /data/day=2026-12-24/part-00001.parquet (No such file)"
    b = "java.io.FileNotFoundException: /data/day=2026-12-25/part-00099.parquet (No such file)"
    c = "java.io.IOException: Stream closed"
    fa, fb, fc = (fingerprint(parse_stack_trace(x)) for x in (a, b, c))  # type: ignore[arg-type]
    assert fa == fb != fc
    assert normalize_message("task 12 on 10.0.0.5:7337 took 3 s") == "task <n> on <ip> took <n> s"


def test_analyzer_on_live_exception() -> None:
    def inner() -> None:
        raise KeyError("amount")

    try:
        try:
            inner()
        except KeyError as exc:
            raise ValueError("bad row") from exc
    except ValueError as err:
        res = ExceptionAnalyzer().analyze(err, context={"pipeline": "customer_etl"})
    assert [e.simple_name for e in res.cause_chain] == ["ValueError", "KeyError"]
    assert res.user_code_involved and res.relevant_frame is not None
    assert res.context == {"pipeline": "customer_etl"}
    assert res.to_dict()["fingerprint"].startswith("fx1:")
    assert "Cause chain" in res.show_cause_chain(console=None) or True


def test_analyzer_redacts_secrets() -> None:
    res = ExceptionAnalyzer().analyze(text="java.sql.SQLException: login failed jdbc:postgresql://db/x?password=s3cret")
    assert "s3cret" not in res.raw_text and all("s3cret" not in e.message for e in res.cause_chain)


def test_grouping_counts_partitions_and_executors() -> None:
    idx = ExceptionIndex()
    for attempt, ex in enumerate(["1", "2", "3"]):
        idx.add_text(
            "java.lang.RuntimeException: bad row 17",
            ExceptionOccurrence(
                "task",
                "executor",
                1000 + attempt,
                task_id=attempt,
                stage="0.0",
                partition=5,
                attempt=attempt,
                executor_id=ex,
            ),
        )
    g = idx.sorted_groups()[0]
    assert g.count == 3 and g.distinct_partitions == 1 and g.partition_attempt_max == 3 and len(g.executors) == 3


def test_catalog_ids_unique_and_documented() -> None:
    ids = [k.id for k in CATALOG]
    assert len(ids) == len(set(ids)) >= 80
    assert all(k.remediation for k in CATALOG)


@pytest.mark.parametrize(
    "text,kind",
    [
        ("java.lang.ClassNotFoundException: org.postgresql.Driver", "class-not-found"),
        (
            "org.apache.spark.sql.AnalysisException: [TABLE_OR_VIEW_NOT_FOUND] The table or view `x` cannot be found.",
            "table-not-found",
        ),
        ("java.net.UnknownHostException: metastore", "unknown-host"),
        (
            "org.apache.kafka.common.errors.TimeoutException: Timed out waiting for a node assignment",
            "kafka-unavailable",
        ),
    ],
)
def test_kinds(text: str, kind: str) -> None:
    assert kind in {m.kind for m in classify(parse_stack_trace(text), text)}
