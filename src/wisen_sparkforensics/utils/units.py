"""Parsing and formatting of Spark sizes, durations and timestamps."""

from __future__ import annotations

import re
from datetime import datetime, timezone

_SIZE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgtp]?)(i?b)?\s*$", re.IGNORECASE)
_MULT = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4, "p": 1024**5}
_DURATION = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|min|h|d|us|ns)?\s*$", re.IGNORECASE)
_DUR_MULT = {"ns": 1e-6, "us": 1e-3, "ms": 1.0, "s": 1000.0, "m": 60000.0, "min": 60000.0, "h": 3.6e6, "d": 8.64e7}


def parse_size(value: str | int | float | None, default_unit: str = "") -> float | None:
    """Spark size string to bytes: ``4g`` -> 4 GiB, ``512m``, ``1024`` (unit from ``default_unit``)."""
    if value is None:
        return None
    if isinstance(value, int | float):
        return float(value) * _MULT.get(default_unit.lower(), 1)
    m = _SIZE.match(str(value))
    if not m:
        return None
    unit = (m.group(2) or default_unit).lower()
    return float(m.group(1)) * _MULT.get(unit, 1)


def parse_duration_ms(value: str | int | float | None, default_unit: str = "ms") -> float | None:
    """Spark duration string to milliseconds: ``120s``, ``10min``, ``500ms``, ``60`` (default unit)."""
    if value is None:
        return None
    if isinstance(value, int | float):
        return float(value) * _DUR_MULT[default_unit]
    m = _DURATION.match(str(value))
    if not m:
        return None
    return float(m.group(1)) * _DUR_MULT[(m.group(2) or default_unit).lower()]


def fmt_bytes(n: float | None) -> str:
    if n is None:
        return "n/a"
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} PiB"  # pragma: no cover


def fmt_ms(ms: float | None) -> str:
    if ms is None:
        return "n/a"
    if ms < 1000:
        return f"{ms:.0f} ms"
    s = ms / 1000
    if s < 120:
        return f"{s:.1f} s"
    m = s / 60
    if m < 120:
        return f"{m:.1f} min"
    return f"{m / 60:.1f} h"


def fmt_time(ms: int | None) -> str:
    if ms is None:
        return "n/a"
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


def fmt_pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.0%}"


_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?$")


def parse_iso_ms(text: str | None, *, assume_utc: bool = True) -> int | None:
    """ISO-8601 timestamp to epoch milliseconds. Naive timestamps are taken as UTC when asked."""
    if not text:
        return None
    m = _ISO.match(text.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    micro = int((frac or "0").ljust(6, "0")[:6])
    tzinfo = timezone.utc
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        from datetime import timedelta

        tzinfo = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))
    elif not tz and not assume_utc:
        return None
    dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=tzinfo)
    return int(dt.timestamp() * 1000)
