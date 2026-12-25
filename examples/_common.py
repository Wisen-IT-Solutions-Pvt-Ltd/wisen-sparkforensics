"""Shared paths and helpers for the examples.

Run the examples from a source checkout, for example ``python examples/01_investigate_event_log.py``.
They read the event logs under ``tests/fixtures`` (real Spark 4.0.5 logs, plus synthetic scenarios
that are labelled as synthetic) and write their output to ``examples/output/``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
REAL = FIXTURES / "eventlogs" / "4.0.5"  # real event logs recorded with Spark 4.0.5, sanitized
SYN = FIXTURES / "synthetic"  # synthetic scenarios (platform events Spark cannot produce locally)
OUT = Path(__file__).resolve().parent / "output"
OUT.mkdir(exist_ok=True)


def local_spark(app_name: str = "sparkforensics-example", **conf: str) -> Any:
    """A small local SparkSession with event logging into examples/output/events.

    Extra settings can come from the SPARKFORENSICS_TEST_SPARK_CONF environment variable (a JSON
    object), which is how the Windows filesystem shim from CONTRIBUTING.md is passed.
    """
    from pyspark.sql import SparkSession

    events = OUT / "events"
    events.mkdir(exist_ok=True)
    b = (
        SparkSession.builder.master("local[2]")
        .appName(app_name)
        .config("spark.eventLog.enabled", "true")
        .config("spark.eventLog.dir", events.as_uri())
        .config("spark.eventLog.rolling.enabled", "false")
        .config("spark.sql.shuffle.partitions", "4")
        .config("spark.ui.showConsoleProgress", "false")
    )
    for k, v in {**json.loads(os.environ.get("SPARKFORENSICS_TEST_SPARK_CONF", "{}")), **conf}.items():
        b = b.config(k, v)
    return b.getOrCreate()
