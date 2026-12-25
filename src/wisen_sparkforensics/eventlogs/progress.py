"""Structured Streaming ``StreamingQueryProgress`` JSON -> :class:`StreamingProgress`.

Accepts the JSON written by ``query.lastProgress`` / ``recentProgress`` and the ``progress``
object inside ``QueryProgressEvent`` event-log records (both use the same field names).
"""

from __future__ import annotations

import json
from typing import Any

from ..models.execution import StateOperator, StreamingProgress, StreamingSource
from ..security.redaction import Redactor
from ..utils.units import parse_iso_ms

_MAX_OFFSET_CHARS = 2000


def num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    try:
        return float(str(value).replace(",", ""))
    except ValueError:
        return None


def _offset(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{") and len(stripped) <= _MAX_OFFSET_CHARS:
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return stripped[:_MAX_OFFSET_CHARS]
        return stripped[:_MAX_OFFSET_CHARS]
    text = json.dumps(value, default=str)
    return value if len(text) <= _MAX_OFFSET_CHARS else text[:_MAX_OFFSET_CHARS]


def parse_progress(p: dict[str, Any], redactor: Redactor) -> StreamingProgress | None:
    if not isinstance(p, dict) or not p.get("id"):
        return None
    durations = {str(k): v for k, v in ((p.get("durationMs") or {}).items()) if num(v) is not None}
    states = []
    for s in p.get("stateOperators") or []:
        if not isinstance(s, dict):
            continue
        custom = {str(k): float(v) for k, v in (s.get("customMetrics") or {}).items() if num(v) is not None}
        states.append(
            StateOperator(
                name=str(s.get("operatorName", "")),
                num_rows_total=num(s.get("numRowsTotal")),
                num_rows_updated=num(s.get("numRowsUpdated")),
                memory_used_bytes=num(s.get("memoryUsedBytes")),
                num_rows_dropped_by_watermark=num(s.get("numRowsDroppedByWatermark")),
                num_shuffle_partitions=num(s.get("numShufflePartitions")),
                custom_metrics=custom,
            )
        )
    sources = []
    for s in p.get("sources") or []:
        if not isinstance(s, dict):
            continue
        sources.append(
            StreamingSource(
                description=redactor.redact_text(str(s.get("description", ""))[:300]),
                start_offset=_offset(s.get("startOffset")),
                end_offset=_offset(s.get("endOffset")),
                latest_offset=_offset(s.get("latestOffset")),
                num_input_rows=num(s.get("numInputRows")),
                input_rows_per_second=num(s.get("inputRowsPerSecond")),
                processed_rows_per_second=num(s.get("processedRowsPerSecond")),
                metrics={str(k): v for k, v in (s.get("metrics") or {}).items()},
            )
        )
    sink = p.get("sink") or {}
    event_time = p.get("eventTime") or {}
    ts = str(p.get("timestamp", ""))
    return StreamingProgress(
        query_id=str(p.get("id")),
        run_id=str(p.get("runId", "")),
        name=p.get("name"),
        batch_id=int(p.get("batchId", 0) or 0),
        timestamp=ts,
        timestamp_ms=parse_iso_ms(ts),
        batch_duration_ms=num(p.get("batchDuration")),
        num_input_rows=num(p.get("numInputRows")),
        input_rows_per_second=num(p.get("inputRowsPerSecond")),
        processed_rows_per_second=num(p.get("processedRowsPerSecond")),
        durations={k: float(v) for k, v in durations.items()},
        watermark=event_time.get("watermark") if isinstance(event_time, dict) else None,
        state_operators=states,
        sources=sources,
        sink=redactor.redact_text(str(sink.get("description", ""))[:300]) if isinstance(sink, dict) else "",
        sink_output_rows=num(sink.get("numOutputRows")) if isinstance(sink, dict) else None,
    )
