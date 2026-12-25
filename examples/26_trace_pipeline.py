"""Trace DataFrame transformations so a failure can be tied to the step that introduced it.

Tracing records transformations and their plans on the driver; it starts no extra Spark jobs.
"""

from pyspark.sql import functions as F

from _common import OUT, local_spark
from wisen_sparkforensics import trace_pipeline

spark = local_spark("traced-pipeline")


@F.udf("int")
def parse(v: int) -> int:
    if v == 7:
        raise ValueError(f"cannot parse {v}")
    return v


with trace_pipeline(spark, name="orders", capture_plan=True) as tracer:
    orders = tracer.track(spark.range(20), name="orders").withColumnRenamed("id", "order_id")
    parsed = orders.filter("order_id >= 0").withColumn("amount", parse("order_id"))
    totals = parsed.groupBy((F.col("order_id") % 3).alias("bucket")).agg(F.sum("amount"))
    try:
        totals.collect()
    except Exception as exc:
        print("action failed:", type(exc).__name__)

for node in tracer.nodes.values():
    print(f"{node.id} {node.op:<20} {'python UDF' if node.possibly_udf else ''}")
for action in tracer.failed_actions():
    print("failed action:", action.action, "| error kinds:", action.error["kinds"] if action.error else None)
    print("localization:", action.localization)
print("wrote", tracer.export(OUT / "orders-trace.json"))
spark.stop()
