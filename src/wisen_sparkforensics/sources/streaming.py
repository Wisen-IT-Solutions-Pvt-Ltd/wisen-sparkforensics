"""Structured Streaming progress files (``lastProgress`` / ``recentProgress`` JSON, JSON Lines)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..eventlogs.progress import parse_progress
from ..models.execution import StreamingQuery
from ..security.redaction import DEFAULT_REDACTOR, Redactor
from ..security.safe_io import iter_json_records


def load_progress(
    path: str | Path, *, redactor: Redactor | None = None, max_per_query: int = 5000
) -> list[StreamingQuery]:
    """Read progress records. Accepts a JSON array, JSON Lines, or listener-event records with ``progress``."""
    red = redactor or DEFAULT_REDACTOR
    queries: dict[str, StreamingQuery] = {}
    for rec in iter_json_records(Path(path)):
        _ingest(rec, queries, red, max_per_query)
    for q in queries.values():
        q.progress.sort(key=lambda p: (p.timestamp_ms or 0, p.batch_id))
    return list(queries.values())


def queries_from_records(records: list[dict[str, Any]], *, redactor: Redactor | None = None) -> list[StreamingQuery]:
    queries: dict[str, StreamingQuery] = {}
    for rec in records:
        _ingest(rec, queries, redactor or DEFAULT_REDACTOR, 5000)
    return list(queries.values())


def _ingest(rec: Any, queries: dict[str, StreamingQuery], red: Redactor, cap: int) -> None:
    if not isinstance(rec, dict):
        return
    event = str(rec.get("Event", ""))
    if event.endswith("QueryTerminatedEvent"):
        q = queries.setdefault(str(rec.get("id")), StreamingQuery(query_id=str(rec.get("id"))))
        if rec.get("exception"):
            q.exception = red.redact_text(str(rec["exception"]))[:20000]
        q.error_class = rec.get("errorClassOnException")
        return
    payload = rec.get("progress") if isinstance(rec.get("progress"), dict) else rec
    if not isinstance(payload, dict):
        return
    prog = parse_progress(payload, red)
    if prog is None:
        return
    q = queries.setdefault(prog.query_id, StreamingQuery(query_id=prog.query_id))
    q.name = q.name or prog.name
    if prog.run_id and prog.run_id not in q.run_ids:
        q.run_ids.append(prog.run_id)
    q.progress.append(prog)
    if len(q.progress) > cap:
        q.progress.pop(0)
        q.progress_dropped += 1
