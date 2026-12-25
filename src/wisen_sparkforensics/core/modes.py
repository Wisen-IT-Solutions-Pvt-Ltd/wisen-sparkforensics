"""Operating modes. Default to the least intrusive mode that answers the question."""

from __future__ import annotations

from dataclasses import dataclass

from ..exceptions import AuthorizationRequiredError
from ..models.common import Mode


@dataclass(frozen=True)
class ModeInfo:
    mode: Mode
    capabilities: tuple[str, ...]
    permissions: str
    overhead: str
    data_scope: str
    security: str
    limitations: str


MODES: dict[Mode, ModeInfo] = {
    Mode.OFFLINE: ModeInfo(
        Mode.OFFLINE,
        (
            "event logs",
            "driver/executor/application logs",
            "GC logs",
            "platform exports",
            "streaming progress files",
            "investigation bundles",
            "stack traces",
            "historical comparison",
        ),
        "Read access to the files.",
        "Local CPU and memory only; no cluster load.",
        "Only the files you pass.",
        "Inputs are treated as untrusted; nothing in them is executed.",
        "Sees only what the files contain; no live state.",
    ),
    Mode.LIVE_READ_ONLY: ModeInfo(
        Mode.LIVE_READ_ONLY,
        (
            "application id, version, configuration",
            "Spark REST API (UI or History Server)",
            "statusTracker (classic)",
            "streaming query status and progress",
        ),
        "Access to the SparkSession object or the Spark UI/History Server URL.",
        "A few REST GET requests; no Spark jobs.",
        "Runtime metadata and metrics; no data rows.",
        "Configuration values are redacted when collected.",
        "Spark Connect sessions expose no SparkContext, statusTracker or UI URL.",
    ),
    Mode.INSTRUMENTED: ModeInfo(
        Mode.INSTRUMENTED,
        (
            "DataFrame transformation tracing (explicit wrappers)",
            "streaming progress listener",
            "executor environment fingerprints",
        ),
        "Explicit authorization in code (authorized=True) and permission to change the application.",
        "Small: wrapper bookkeeping; environment capture runs one tiny job.",
        "Plan metadata, schemas, timings, package versions; no data rows.",
        "Wrappers are local to the traced pipeline; PySpark is never monkey-patched.",
        "Optimizations may merge or remove traced transformations.",
    ),
    Mode.DEEP: ModeInfo(
        Mode.DEEP,
        ("bounded data sampling and key profiling", "data contract validation"),
        "Explicit authorization (authorized=True) and read access to the data.",
        "Runs Spark jobs over a bounded sample; cost depends on the input.",
        "Aggregates over sampled rows; raw values only when explicitly requested, redacted.",
        "Results may reveal data characteristics; reports contain counts, not records, by default.",
        "Samples can miss rare values.",
    ),
}


def require_mode(current: Mode, needed: Mode, *, authorized: bool, action: str) -> None:
    """Raise unless the configured mode allows ``needed`` and the caller authorized it explicitly."""
    if needed.level > current.level:
        raise AuthorizationRequiredError(
            f"{action} needs {needed.value} mode; the investigation runs in {current.value} mode"
        )
    if needed.level >= Mode.INSTRUMENTED.level and not authorized:
        raise AuthorizationRequiredError(f"{action} needs explicit authorization (authorized=True)")
