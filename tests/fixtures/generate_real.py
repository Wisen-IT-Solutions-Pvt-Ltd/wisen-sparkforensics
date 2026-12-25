"""Generate real event logs and REST API snapshots with local PySpark (controlled failures only).

Every failure here is small and deterministic: an exception raised in a UDF, an ANSI error on
three rows, a missing module, a tiny maxResultSize, a corrupt file the script writes itself.
Nothing exhausts memory, disk or the network. The recorded logs are then passed through
``sanitize.py``, which removes the user name, host name, IP addresses and local paths. Run:

    python tests/fixtures/generate_real.py            # needs pyspark and Java
    SPARKFORENSICS_TEST_SPARK_CONF='{"k": "v"}'       # extra Spark conf (e.g. a Windows filesystem shim)
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).parent


def session(name: str, events: Path, extra: dict[str, str] | None = None, master: str = "local[2,4]"):  # type: ignore[no-untyped-def]
    from pyspark.sql import SparkSession

    b = (
        SparkSession.builder.appName(name)
        .master(master)
        .config("spark.eventLog.enabled", "true")
        .config("spark.eventLog.dir", events.as_uri())
        .config("spark.eventLog.compress", "false")
        .config("spark.eventLog.rolling.enabled", "false")
        .config("spark.ui.enabled", "true")
        .config("spark.ui.port", "4050")
        .config("spark.sql.shuffle.partitions", "8")
        .config("spark.ui.showConsoleProgress", "false")
        .config("spark.python.worker.faulthandler.enabled", "true")
    )
    for k, v in json.loads(os.environ.get("SPARKFORENSICS_TEST_SPARK_CONF", "{}")).items():
        b = b.config(k, v)
    for k, v in (extra or {}).items():
        b = b.config(k, v)
    return b.getOrCreate()


def expect_failure(fn: Callable[[], object]) -> str:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - the scenario is supposed to fail
        return type(exc).__name__
    return "no-failure"


def scenario_udf_failure(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    from pyspark.sql import functions as F

    @F.udf("int")
    def parse(x: str) -> int:
        return int(x)  # 'bad' raises ValueError on every attempt

    df = spark.createDataFrame([(str(i),) for i in range(200)] + [("bad",)], ["v"]).repartition(4)
    expect_failure(lambda: df.select(parse("v").alias("n")).agg(F.sum("n")).collect())


def scenario_divide_by_zero(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    df = spark.range(0, 1000, numPartitions=4).selectExpr("id", "id % 10 AS d")
    expect_failure(lambda: df.selectExpr("sum(id / d)").collect())


def scenario_module_missing(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    from pyspark.sql import functions as F

    @F.udf("string")
    def geo(x: int) -> str:
        import shapely_not_installed  # noqa: F401

        return str(x)

    expect_failure(lambda: spark.range(10).select(geo("id")).collect())


def scenario_max_result_size(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    df = spark.range(0, 200000, numPartitions=8).selectExpr(
        "id", "sha2(cast(id AS string), 512) AS pad"
    )  # incompressible
    expect_failure(lambda: df.collect())


def scenario_schema_mismatch(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    a, b = work / "t" / "part=a", work / "t" / "part=b"
    spark.range(100).selectExpr("cast(id AS int) AS amount").write.parquet(str(a))
    spark.range(100).selectExpr("cast(id AS string) AS amount").write.parquet(str(b))
    expect_failure(
        lambda: spark.read.schema("amount int, part string").parquet(str(work / "t")).agg({"amount": "sum"}).collect()
    )


def scenario_corrupt_parquet(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    d = work / "c"
    spark.range(100).write.parquet(str(d))
    (d / "part-99999-corrupt.parquet").write_bytes(b"this is not parquet" * 10)
    expect_failure(lambda: spark.read.schema("id long").parquet(str(d)).count())


def scenario_malformed_json(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    f = work / "in.json"
    f.write_text('{"id": 1, "amount": 5}\n{"id": 2, "amount": "x"\n{"id": 3, "amount": 7}\n', encoding="utf-8")
    expect_failure(lambda: spark.read.schema("id int, amount int").option("mode", "FAILFAST").json(str(f)).count())


def scenario_worker_crash(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    from pyspark.sql import functions as F

    @F.udf("int")
    def crash(x: int) -> int:
        if x == 7:
            os._exit(3)
        return x

    expect_failure(lambda: spark.range(20, numPartitions=2).select(crash("id")).collect())


def scenario_transient_retry(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    from pyspark import TaskContext
    from pyspark.sql import functions as F

    @F.udf("long")
    def flaky(x: int) -> int:
        ctx = TaskContext.get()
        if ctx is not None and ctx.partitionId() == 0 and ctx.attemptNumber() == 0:
            raise RuntimeError("synthetic transient failure on the first attempt")
        return x

    spark.range(0, 1000, numPartitions=4).select(flaky("id").alias("v")).agg(F.sum("v")).collect()


def scenario_healthy(spark, work: Path, rows: int = 200000) -> None:  # type: ignore[no-untyped-def]
    df = spark.range(0, rows, numPartitions=8).selectExpr("id", "id % 97 AS k")
    df.groupBy("k").count().collect()
    df.join(df.selectExpr("k AS k2", "id AS id2").limit(1000), df.k == F_col("k2")).count()


def F_col(name: str):  # type: ignore[no-untyped-def]
    from pyspark.sql import functions as F

    return F.col(name)


def scenario_skew(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    df = spark.range(0, 400000, numPartitions=8).selectExpr(
        "CASE WHEN id % 10 < 8 THEN 0 ELSE id % 1000 END AS k", "id"
    )
    df.groupBy("k").agg({"id": "sum"}).collect()


def scenario_streaming_state(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    q = (
        spark.readStream.format("rate")
        .option("rowsPerSecond", 200)
        .load()
        .selectExpr("value % 1000 AS k")
        .groupBy("k")
        .count()
        .writeStream.format("memory")
        .queryName("counts")
        .outputMode("complete")
        .option("checkpointLocation", str(work / "chk"))
        .trigger(processingTime="1 second")
        .start()
    )
    time.sleep(14)
    q.stop()


def scenario_streaming_failure(spark, work: Path) -> None:  # type: ignore[no-untyped-def]
    def sink(df, batch_id: int) -> None:  # type: ignore[no-untyped-def]
        if batch_id >= 3:
            raise RuntimeError("downstream warehouse rejected the batch")
        df.count()

    q = (
        spark.readStream.format("rate")
        .option("rowsPerSecond", 50)
        .load()
        .writeStream.foreachBatch(sink)
        .option("checkpointLocation", str(work / "chk2"))
        .trigger(processingTime="1 second")
        .start()
    )
    expect_failure(lambda: q.awaitTermination(30))
    if q.isActive:
        q.stop()


SCENARIOS: dict[str, tuple[Callable[..., None], dict[str, str]]] = {
    "udf-failure": (scenario_udf_failure, {}),
    "divide-by-zero": (scenario_divide_by_zero, {}),
    "module-missing": (scenario_module_missing, {}),
    "max-result-size": (scenario_max_result_size, {"spark.driver.maxResultSize": "1m"}),
    "schema-mismatch": (scenario_schema_mismatch, {}),
    "corrupt-parquet": (scenario_corrupt_parquet, {}),
    "malformed-json": (scenario_malformed_json, {}),
    "worker-crash": (scenario_worker_crash, {}),
    "transient-retry": (scenario_transient_retry, {}),
    "healthy-baseline": (scenario_healthy, {}),
    "healthy-drift": (scenario_healthy, {"spark.sql.shuffle.partitions": "64", "spark.sql.adaptive.enabled": "false"}),
    "skew": (scenario_skew, {"spark.sql.adaptive.enabled": "false"}),
    "streaming-state": (scenario_streaming_state, {}),
    "streaming-failure": (scenario_streaming_failure, {}),
}
REST_FOR = {"udf-failure"}


def capture_rest(spark, out: Path) -> None:  # type: ignore[no-untyped-def]
    import httpx

    app_id = spark.sparkContext.applicationId
    base = (spark.sparkContext.uiWebUrl or "http://localhost:4050").rstrip("/") + "/api/v1"
    out.mkdir(parents=True, exist_ok=True)
    paths = {
        "application.json": f"/applications/{app_id}",
        "environment.json": f"/applications/{app_id}/environment",
        "jobs.json": f"/applications/{app_id}/jobs",
        "stages.json": f"/applications/{app_id}/stages?details=false",
        "allexecutors.json": f"/applications/{app_id}/allexecutors",
        "sql.json": f"/applications/{app_id}/sql?details=true&planDescription=true&length=500",
    }
    for fname, path in paths.items():
        r = httpx.get(base + path, timeout=30)
        (out / fname).write_text(r.text, encoding="utf-8")
    stages = json.loads((out / "stages.json").read_text(encoding="utf-8"))
    for s in stages:
        if s.get("numFailedTasks"):
            r = httpx.get(
                base
                + f"/applications/{app_id}/stages/{s['stageId']}/{s['attemptId']}/taskList?length=200&status=FAILED",
                timeout=30,
            )
            (out / f"tasks-{s['stageId']}-{s['attemptId']}.json").write_text(r.text, encoding="utf-8")
    (out / "APP_ID").write_text(app_id, encoding="utf-8")


def main() -> None:
    import pyspark

    version = pyspark.__version__
    dest = HERE / "eventlogs" / version
    dest.mkdir(parents=True, exist_ok=True)
    only = set(sys.argv[1:])
    for name, (fn, conf) in SCENARIOS.items():
        if only and name not in only:
            continue
        events = Path(tempfile.mkdtemp(prefix="sf-events-"))
        work = Path(tempfile.mkdtemp(prefix="sf-work-"))
        spark = session(name, events, conf)
        try:
            fn(spark, work)
            if name in REST_FOR:
                capture_rest(spark, HERE / "rest" / version)
        finally:
            spark.stop()
        logs = [p for p in events.iterdir() if p.is_file()]
        assert len(logs) == 1, logs
        data = logs[0].read_bytes()
        (dest / f"{name}.jsonl.gz").write_bytes(gzip.compress(data, mtime=0))
        print(f"{name}: {len(data)} bytes")
        shutil.rmtree(events, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)
    sys.path.insert(0, str(HERE))
    import sanitize

    if sanitize.main() != 0:
        raise SystemExit("machine-specific details remain in the fixtures; see the output above")


if __name__ == "__main__":
    main()
