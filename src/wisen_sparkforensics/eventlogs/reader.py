"""Event-log discovery and bounded line iteration.

Layouts supported:

* single files: ``<appId>[_<attempt>][.codec][.inprogress]`` (and ``.json``/``.log``/``.jsonl`` copies);
* rolling logs (Spark 3.0+, default in Spark 4): ``eventlog_v2_<appId>/events_<n>_<appId>[.codec]``
  plus an ``appstatus_<appId>[.inprogress]`` marker;
* a directory containing any number of the above (one source per application).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ..exceptions import EventLogError
from ..models.execution import ParseDiagnostics
from .codecs import codec_for, decoder

_ROLLING_DIR = re.compile(r"^eventlog_v2_(?P<app>.+)$")
_ROLLING_FILE = re.compile(
    r"^events_(?P<index>\d+)_(?P<app>.+?)(?:\.(?:lz4|lzf|snappy|zstd|zst|gz))?(?:\.inprogress)?$"
)
_SKIP_SUFFIXES = (".crc", ".tmp", ".DS_Store")


@dataclass
class EventLogSource:
    """One application's event log (possibly several rolling files)."""

    name: str
    files: list[Path] = field(default_factory=list)
    in_progress: bool = False
    rolling: bool = False

    @property
    def codec(self) -> str | None:
        return codec_for(self.files[0].name) if self.files else None


def _rolling_source(directory: Path) -> EventLogSource:
    m = _ROLLING_DIR.match(directory.name)
    app = m.group("app") if m else directory.name
    parts = []
    in_progress = False
    for f in directory.iterdir():
        if f.name.startswith("appstatus_"):
            in_progress = f.name.endswith(".inprogress")
            continue
        fm = _ROLLING_FILE.match(f.name)
        if fm and f.is_file():
            parts.append((int(fm.group("index")), f))
    if not parts:
        raise EventLogError(f"rolling event-log directory {directory} has no events_* files")
    parts.sort()
    return EventLogSource(name=app, files=[p for _, p in parts], in_progress=in_progress, rolling=True)


def discover(path: str | Path) -> list[EventLogSource]:
    p = Path(path)
    if not p.exists():
        raise EventLogError(f"event log not found: {p}")
    if p.is_file():
        return [EventLogSource(name=_app_name(p.name), files=[p], in_progress=p.name.endswith(".inprogress"))]
    if _ROLLING_DIR.match(p.name):
        return [_rolling_source(p)]
    sources: list[EventLogSource] = []
    for child in sorted(p.iterdir()):
        if child.name.startswith(".") or child.name.endswith(_SKIP_SUFFIXES):
            continue
        if child.is_dir() and _ROLLING_DIR.match(child.name):
            sources.append(_rolling_source(child))
        elif child.is_file():
            sources.append(
                EventLogSource(
                    name=_app_name(child.name), files=[child], in_progress=child.name.endswith(".inprogress")
                )
            )
    if not sources:
        raise EventLogError(f"no event logs found in {p}")
    return sources


def _app_name(filename: str) -> str:
    name = filename
    for suffix in (".inprogress", ".lz4", ".lzf", ".snappy", ".zstd", ".zst", ".gz", ".jsonl", ".json", ".log"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def iter_lines(
    source: EventLogSource,
    diagnostics: ParseDiagnostics,
    *,
    max_bytes: int,
    max_line_bytes: int,
) -> Iterator[bytes]:
    """Yield complete JSON lines. Over-long lines are skipped and counted; a byte budget is enforced."""
    total = 0
    diagnostics.files = [str(f) for f in source.files]
    diagnostics.in_progress = source.in_progress
    diagnostics.codec = source.codec
    diagnostics.rolling = source.rolling
    for path in source.files:
        dec = decoder(codec_for(path.name))
        buf = bytearray()
        skipping = False
        try:
            with path.open("rb") as fh:
                for chunk in dec(fh):
                    total += len(chunk)
                    if total > max_bytes:
                        diagnostics.limit_reached = (
                            f"stopped after {max_bytes} uncompressed bytes (limits.max_eventlog_bytes)"
                        )
                        diagnostics.bytes_read = total
                        return
                    start = 0
                    while True:
                        nl = chunk.find(b"\n", start)
                        if nl < 0:
                            if not skipping:
                                buf += chunk[start:]
                                if len(buf) > max_line_bytes:
                                    skipping = True
                                    buf.clear()
                            break
                        if skipping:
                            diagnostics.malformed_lines += 1
                            diagnostics.notes.append(f"skipped an event larger than {max_line_bytes} bytes")
                            skipping = False
                        else:
                            buf += chunk[start:nl]
                            if len(buf) > max_line_bytes:
                                diagnostics.malformed_lines += 1
                                diagnostics.notes.append(f"skipped an event larger than {max_line_bytes} bytes")
                            elif buf.strip():
                                diagnostics.lines_read += 1
                                yield bytes(buf)
                        buf.clear()
                        start = nl + 1
        except OSError as exc:
            raise EventLogError(f"cannot read {path}: {exc}") from exc
        if buf.strip() and not skipping:
            diagnostics.lines_read += 1
            diagnostics.truncated_final_line = True
            yield bytes(buf)
    diagnostics.bytes_read = total
