"""Version-isolated access to Spark internals. Everything here is optional and read-only.

Private JVM handles (``df._jdf``) exist only in classic sessions. Each probe is guarded: when an
interface is missing (Spark Connect, a different version), the caller gets ``None`` and records
that the information was unavailable, instead of failing.
"""

from __future__ import annotations

from typing import Any

from ..utils.logging import get_logger

log = get_logger("adapters")


def is_connect(obj: Any) -> bool:
    return "connect" in type(obj).__module__


def pyspark_version() -> str | None:
    try:
        import pyspark
    except ImportError:
        return None
    return str(pyspark.__version__)


def logical_plan_text(df: Any, *, limit: int = 200_000) -> str | None:
    """Analyzed logical plan text (classic: QueryExecution.analyzed; Connect: not available)."""
    if is_connect(df):
        return None
    try:
        text = str(df._jdf.queryExecution().analyzed().toString())
    except Exception as exc:  # noqa: BLE001 - private interface; absence is the answer
        log.debug("logical plan unavailable: %s", exc)
        return None
    return text[:limit]


def python_eval_count(df: Any) -> int | None:
    """Number of Python UDF evaluation nodes in the optimized logical plan (classic sessions).

    Optimization runs on the driver and starts no Spark job. ``None`` when unavailable.
    """
    if is_connect(df):
        return None
    try:
        text = str(df._jdf.queryExecution().optimizedPlan().toString())
    except Exception as exc:  # noqa: BLE001 - private interface; absence is the answer
        log.debug("optimized plan unavailable: %s", exc)
        return None
    return text.count("EvalPython") + text.count("PythonUDF")


def session_kind(spark: Any) -> str:
    return "connect" if is_connect(spark) else "classic"
