"""PySpark errors: Py4J wrappers, Python worker tracebacks and Spark error classes are unwrapped."""

from wisen_sparkforensics import ExceptionAnalyzer, parse_stack_trace

TRACE = """Traceback (most recent call last):
  File "/jobs/orders.py", line 42, in <module>
    df.write.parquet(out)
pyspark.errors.exceptions.captured.PythonException:
  An exception was thrown from the Python worker. Please see the stack trace below.
Traceback (most recent call last):
  File "/jobs/udfs.py", line 7, in parse_amount
    return int(value) / rate
ZeroDivisionError: division by zero
"""

parsed = parse_stack_trace(TRACE)
for depth, exc in enumerate(parsed.chain()):
    print("  " * depth + f"{exc.class_name}: {exc.message.splitlines()[0] if exc.message else ''}")

result = ExceptionAnalyzer().analyze(TRACE)
frame = result.relevant_frame
print("relevant user frame:", f"{frame.module}:{frame.line} in {frame.function}" if frame else "none")
print("category:", result.category.value, "| severity:", result.severity.value)
