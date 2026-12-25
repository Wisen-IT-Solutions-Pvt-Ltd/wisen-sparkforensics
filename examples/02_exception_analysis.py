"""Analyze a pasted stack trace without any event log: cause chain, failure kind, recommendations."""

from wisen_sparkforensics import ExceptionAnalyzer

TRACE = """org.apache.spark.SparkException: Job aborted due to stage failure: Task 3 in stage 2.0 failed 4 times
Caused by: java.lang.OutOfMemoryError: Java heap space
\tat java.util.Arrays.copyOf(Arrays.java:3236)
\tat org.apache.spark.sql.execution.aggregate.HashAggregateExec.doExecute(HashAggregateExec.scala:120)
"""

result = ExceptionAnalyzer().analyze(TRACE)
result.show_cause_chain()
result.show_recommendations()
print("root cause class:", result.root_cause.class_name if result.root_cause else None)
print("fingerprint (stable across runs):", result.fingerprint)
print("failure kinds:", [m.fk.id for m in result.kinds])
