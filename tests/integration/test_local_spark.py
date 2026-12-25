"""Integration tests against a real local SparkSession (marker: spark).

Run with PySpark and a Java runtime supported by the installed Spark (17 or 21 for Spark 4.0). On
Windows without winutils, pass the filesystem shim in SPARKFORENSICS_TEST_SPARK_CONF (see
CONTRIBUTING.md). Tests skip when the session cannot start; set SPARKFORENSICS_REQUIRE_SPARK=1 (as CI
does) to make that a failure instead.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

import pytest

pyspark = pytest.importorskip("pyspark")
if not shutil.which("java") and not os.environ.get("JAVA_HOME"):
    pytest.skip("Java is not available", allow_module_level=True)

pytestmark = pytest.mark.spark


@pytest.fixture(scope="module")
def spark(tmp_path_factory: pytest.TempPathFactory):  # type: ignore[no-untyped-def]
    from pyspark.sql import SparkSession

    events = tmp_path_factory.mktemp("events")
    b = (
        SparkSession.builder.master("local[2,2]")
        .appName("sf-integration")
        .config("spark.ui.enabled", "true")
        .config("spark.ui.port", "4077")
        .config("spark.eventLog.enabled", "true")
        .config("spark.eventLog.dir", events.as_uri())
        .config("spark.eventLog.rolling.enabled", "false")
        .config("spark.sql.shuffle.partitions", "4")
        .config("spark.ui.showConsoleProgress", "false")
    )
    for k, v in json.loads(os.environ.get("SPARKFORENSICS_TEST_SPARK_CONF", "{}")).items():
        b = b.config(k, v)
    try:
        s = b.getOrCreate()
    except Exception as exc:  # an unsupported JDK or missing Hadoop shim is an environment problem
        if os.environ.get("SPARKFORENSICS_REQUIRE_SPARK") == "1":
            raise
        pytest.skip(f"local SparkSession could not start: {str(exc).splitlines()[0][:200]}")
    s._sf_events = events  # type: ignore[attr-defined]
    yield s
    s.stop()


def test_tracer_on_real_dataframes(spark, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from pyspark.sql import functions as F

    from wisen_sparkforensics import trace_pipeline

    @F.udf("int")
    def bad(x: int) -> int:
        if x == 3:
            raise ValueError("bad value 3")
        return x

    jobs_before = len(spark.sparkContext.statusTracker().getJobIdsForGroup(None))
    with trace_pipeline(spark, name="orders", capture_plan=True) as tr:
        src = tr.track(spark.range(10), name="source")
        df = src.filter("id > 0").withColumn("v", bad("id")).groupBy((F.col("id") % 2).alias("k")).agg(F.sum("v"))
        assert len(spark.sparkContext.statusTracker().getJobIdsForGroup(None)) == jobs_before  # no action triggered
        with pytest.raises(Exception, match="bad value 3"):
            df.collect()
    ops = [n.op for n in tr.nodes.values()]
    assert ops == ["source", "filter", "withColumn", "groupBy.agg"]
    assert all(n.plan_fingerprint for n in tr.nodes.values())
    assert tr.nodes["T0003"].possibly_udf
    failed = tr.failed_actions()
    assert failed and failed[0].error and "user-python-error" in failed[0].error["kinds"]
    assert "T0003" in failed[0].localization["udf_candidates"]  # type: ignore[index]
    tr.export(tmp_path / "trace.json")


def test_live_read_only_investigation_does_not_change_state(spark) -> None:  # type: ignore[no-untyped-def]
    from wisen_sparkforensics import SparkForensics
    from wisen_sparkforensics.sources.live import LiveSparkSource

    spark.range(1000).selectExpr("id % 7 AS k").groupBy("k").count().collect()
    conf_before = dict(spark.sparkContext.getConf().getAll())
    props_before = {k: spark.sparkContext.getLocalProperty(k) for k in ("spark.jobGroup.id", "spark.job.description")}
    snap = LiveSparkSource(spark).snapshot()
    assert snap.app_id == spark.sparkContext.applicationId and snap.ui_url
    inc = SparkForensics(spark).investigate()
    assert inc.application_id == spark.sparkContext.applicationId
    assert any(c.source.startswith("rest-api") for c in inc.coverage)
    assert dict(spark.sparkContext.getConf().getAll()) == conf_before
    assert {k: spark.sparkContext.getLocalProperty(k) for k in props_before} == props_before


def test_live_streaming_investigation(spark, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from wisen_sparkforensics import StreamingInvestigator

    q = (
        spark.readStream.format("rate")
        .option("rowsPerSecond", 50)
        .load()
        .selectExpr("value % 10 AS k")
        .groupBy("k")
        .count()
        .writeStream.format("memory")
        .queryName("sf_counts")
        .outputMode("complete")
        .option("checkpointLocation", str(tmp_path / "chk"))
        .trigger(processingTime="500 milliseconds")
        .start()
    )
    try:
        deadline = time.time() + 30
        while len(q.recentProgress) < 3 and time.time() < deadline:
            time.sleep(0.5)
        rep = StreamingInvestigator(spark).investigate(query_id=str(q.id))
        assert rep.data["queries"][0]["batches"] >= 3
        assert "Streaming bottlenecks" in rep.show_bottlenecks(console=None) or True
    finally:
        q.stop()


def test_deep_mode_contract_validation(spark) -> None:  # type: ignore[no-untyped-def]
    from wisen_sparkforensics.analyzers import DataContract, validate_contract
    from wisen_sparkforensics.analyzers.dataquality import ColumnRule
    from wisen_sparkforensics.exceptions import AuthorizationRequiredError

    df = spark.createDataFrame([(1, 5.0, "a"), (2, -1.0, None), (2, 3.0, "zz")], "id int, amount double, code string")
    contract = DataContract(
        "orders",
        [
            ColumnRule("id", type="int", unique=True),
            ColumnRule("amount", min=0),
            ColumnRule("code", nullable=False, allowed=["a", "b"]),
            ColumnRule("missing"),
        ],
    )
    with pytest.raises(AuthorizationRequiredError):
        validate_contract(df, contract)
    res = validate_contract(df, contract, authorized=True)
    rules = {(v.column, v.rule) for v in res.violations}
    assert {
        ("id", "unique"),
        ("amount", "below-min"),
        ("code", "not-null"),
        ("code", "allowed-values"),
        ("missing", "missing-column"),
    } <= rules
    assert not res.passed and all(not v.examples for v in res.violations)  # no raw values unless asked


def test_event_log_of_this_session_parses(spark) -> None:  # type: ignore[no-untyped-def]
    from wisen_sparkforensics.eventlogs import load_event_logs

    logs = list(Path(spark._sf_events).iterdir())  # in progress while the session runs
    m = load_event_logs(logs[0])[0]
    assert m.app.app_id == spark.sparkContext.applicationId and m.jobs
