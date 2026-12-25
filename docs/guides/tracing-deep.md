# Tracing and deep investigations

Both need PySpark and explicit opt-in. They are the only features that change what your
application does: tracing wraps DataFrames you hand to it, and deep mode reads data.

## Trace a pipeline (instrumented mode)

```python
from pyspark.sql import functions as F
from wisen_sparkforensics import trace_pipeline

with trace_pipeline(spark, name="orders", capture_plan=True) as tracer:
    orders = tracer.track(spark.read.parquet(path), name="orders")
    enriched = orders.filter("amount > 0").withColumn("score", score_udf("amount"))
    enriched.groupBy("region").agg(F.sum("score")).write.parquet(out)

for action in tracer.failed_actions():
    print(action.action, action.error["kinds"], action.localization)
tracer.export("orders-trace.json")
```

Only DataFrames passed to `tracer.track` are wrapped, and so are the DataFrames derived from
them. PySpark itself is never monkey-patched, and tracing runs no Spark jobs. For each step
the trace records:

- the operation and its call site;
- a plan fingerprint;
- the schema;
- whether a Python UDF was added. This is detected from the optimized plan, so it works for
  UDFs passed as Column expressions.

When an action fails, the failure is localized to candidate steps. Spark runs the plan as a
whole and may fuse or reorder steps, so the localization is a ranked list, with UDF steps first.
It is not an exact answer, and it is reported as `exact: False`. Pass the trace to an
investigation with `ForensicInvestigation().add_trace(tracer)` (rules TRC001 and TRC002).

## Executor environments

`capture_executor_environments(spark, authorized=True)` runs one tiny job that reports the Python
version and installed packages on each executor. DEP011 then compares them with the driver's.

## Deep mode: data

```python
from wisen_sparkforensics.analyzers import DataContract, validate_contract

contract = DataContract.from_yaml("orders-contract.yaml")
result = validate_contract(df, contract, authorized=True, sample_rows=10_000)
```

A contract lists the expected columns, nullability, min and max values, allowed values and a
maximum null fraction. Validation reads a bounded sample and reports counts. It returns example
values only with `include_examples=True`, and those values are redacted. Key profiling for
skew (hot keys, null keys) works the same way: it is bounded, needs `authorized=True`, and
reports counts.

Schema drift needs no data. `compare_schemas(old, new)` and `SchemaHistory` work on schema JSON
(`df.schema.jsonValue()`).
