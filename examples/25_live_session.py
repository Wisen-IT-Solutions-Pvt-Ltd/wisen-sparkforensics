"""Investigate the current SparkSession after a failure (live read-only mode, needs PySpark + Java).

Read-only means the investigation reads the UI's REST API and status tracker; it starts no jobs,
changes no configuration and does not cancel anything.
"""

from pyspark.sql import functions as F

from _common import local_spark
from wisen_sparkforensics import SparkForensics

spark = local_spark("live-investigation", **{"spark.task.maxFailures": "2"})


@F.udf("double")
def ratio(x: int) -> float:
    return 1 / (x % 5)  # fails for every fifth row


try:
    spark.range(100).withColumn("r", ratio("id")).collect()
except Exception as exc:
    print("job failed as intended:", type(exc).__name__)

incident = SparkForensics(spark).investigate()
incident.summary()
incident.show_root_causes()
spark.stop()
