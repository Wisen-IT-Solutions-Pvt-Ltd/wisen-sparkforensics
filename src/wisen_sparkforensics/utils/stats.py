"""Small, dependency-light statistics used by the analyzers."""

from __future__ import annotations

import itertools
import math
from collections.abc import Sequence

import numpy as np


def median(values: Sequence[float]) -> float | None:
    return float(np.median(values)) if len(values) else None


def percentile(values: Sequence[float], q: float) -> float | None:
    return float(np.percentile(values, q)) if len(values) else None


def mad(values: Sequence[float]) -> float | None:
    """Median absolute deviation (unscaled)."""
    if not len(values):
        return None
    arr = np.asarray(values, dtype=float)
    return float(np.median(np.abs(arr - np.median(arr))))


def coefficient_of_variation(values: Sequence[float]) -> float | None:
    if len(values) < 2:
        return None
    arr = np.asarray(values, dtype=float)
    mean = float(arr.mean())
    return float(arr.std(ddof=0) / mean) if mean else None


def gini(values: Sequence[float]) -> float | None:
    """Gini coefficient of non-negative values: 0 = perfectly even, ->1 = concentrated in one."""
    if not len(values):
        return None
    arr = np.sort(np.clip(np.asarray(values, dtype=float), 0, None))
    total = arr.sum()
    if total <= 0:
        return 0.0
    n = arr.size
    index = np.arange(1, n + 1)
    return float((2 * np.sum(index * arr) / (n * total)) - (n + 1) / n)


def zscores(values: Sequence[float]) -> list[float]:
    arr = np.asarray(values, dtype=float)
    std = arr.std(ddof=0)
    if not len(arr) or std == 0:
        return [0.0] * len(arr)
    return [float(x) for x in (arr - arr.mean()) / std]


def modified_zscores(values: Sequence[float]) -> list[float]:
    """Iglewicz-Hoaglin modified z-score: 0.6745 * (x - median) / MAD."""
    arr = np.asarray(values, dtype=float)
    if not len(arr):
        return []
    med = np.median(arr)
    m = np.median(np.abs(arr - med))
    if m == 0:
        mean_ad = np.mean(np.abs(arr - med))
        if mean_ad == 0:
            return [0.0] * len(arr)
        return [float(x) for x in (arr - med) / (1.253314 * mean_ad)]
    return [float(x) for x in 0.6745 * (arr - med) / m]


def iqr_bounds(values: Sequence[float], k: float = 1.5) -> tuple[float, float] | None:
    if len(values) < 4:
        return None
    q1, q3 = np.percentile(values, [25, 75])
    spread = q3 - q1
    return float(q1 - k * spread), float(q3 + k * spread)


def ewma(values: Sequence[float], alpha: float = 0.3) -> list[float]:
    out: list[float] = []
    level: float | None = None
    for v in values:
        level = v if level is None else alpha * v + (1 - alpha) * level
        out.append(level)
    return out


def safe_ratio(num: float | None, den: float | None) -> float | None:
    if num is None or den is None or den == 0:
        return None
    return num / den


def is_monotonic_increasing(values: Sequence[float], *, tolerance: float = 0.0, min_points: int = 3) -> bool:
    if len(values) < min_points:
        return False
    return all(b >= a * (1 - tolerance) for a, b in itertools.pairwise(values)) and values[-1] > values[0]


def linear_slope(values: Sequence[float]) -> float | None:
    if len(values) < 2:
        return None
    x = np.arange(len(values), dtype=float)
    y = np.asarray(values, dtype=float)
    if not np.isfinite(y).all():
        return None
    slope = np.polyfit(x, y, 1)[0]
    return float(slope) if math.isfinite(slope) else None


def pearson(x: Sequence[float], y: Sequence[float]) -> float | None:
    if len(x) < 3 or len(x) != len(y):
        return None
    ax, ay = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
    if ax.std() == 0 or ay.std() == 0:
        return None
    return float(np.corrcoef(ax, ay)[0, 1])
