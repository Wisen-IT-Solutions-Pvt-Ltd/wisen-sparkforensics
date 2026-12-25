"""Spark event-log discovery, decompression and bounded parsing."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from ..config import ForensicsConfig
from ..models.execution import ExecutionModel, ParseDiagnostics
from ..security.redaction import Redactor
from .index import TaskIndex
from .parser import ForensicEventLogParser, ParserOptions
from .reader import EventLogSource, discover, iter_lines


def lines_of(source: EventLogSource, diagnostics: ParseDiagnostics, config: ForensicsConfig) -> Iterator[bytes]:
    return iter_lines(
        source,
        diagnostics,
        max_bytes=config.limits.max_eventlog_bytes,
        max_line_bytes=config.limits.max_line_bytes,
    )


def parse_source(
    source: EventLogSource,
    config: ForensicsConfig | None = None,
    *,
    redactor: Redactor | None = None,
    focus_task_ids: frozenset[int] = frozenset(),
    task_index: TaskIndex | None = None,
    event_filter: frozenset[str] | None = None,
) -> ExecutionModel:
    cfg = config or ForensicsConfig()
    red = redactor or Redactor.from_settings(cfg.redaction)
    diag = ParseDiagnostics()
    parser = ForensicEventLogParser(
        ParserOptions(
            limits=cfg.limits,
            redactor=red,
            focus_task_ids=focus_task_ids,
            task_index=task_index,
            event_filter=event_filter,
        )
    )
    model = parser.parse(lines_of(source, diag, cfg), diag)
    model.source = str(source.files[0]) if len(source.files) == 1 else str(source.files[0].parent)
    return model


def load_event_logs(path: str | Path, config: ForensicsConfig | None = None, **kwargs: object) -> list[ExecutionModel]:
    """Parse every application found at ``path`` (a file, a rolling-log directory or a folder of logs)."""
    return [parse_source(src, config, **kwargs) for src in discover(path)]  # type: ignore[arg-type]


__all__ = [
    "EventLogSource",
    "ForensicEventLogParser",
    "ParserOptions",
    "TaskIndex",
    "discover",
    "iter_lines",
    "load_event_logs",
    "parse_source",
]
