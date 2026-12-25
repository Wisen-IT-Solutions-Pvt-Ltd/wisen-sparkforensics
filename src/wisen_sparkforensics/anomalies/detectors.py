"""Statistical anomaly detection with explainable scores.

An anomaly says a value is unusual for its baseline; it is not a root cause. Every detector
needs a minimum number of baseline samples and reports the score, threshold and baseline it
used. Isolation Forest is available as an optional backend (scikit-learn).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import numpy as np

from ..exceptions import OptionalDependencyError
from ..utils.stats import ewma


@dataclass
class Anomaly:
    metric: str
    value: float
    method: str
    score: float
    threshold: float
    direction: str  # high, low
    baseline_size: int
    baseline_center: float | None = None
    baseline_spread: float | None = None
    explanation: str = ""
    index: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class DetectorConfig:
    min_samples: int = 5
    zscore: float = 3.0
    modified_zscore: float = 3.5
    iqr_k: float = 1.5
    ewma_alpha: float = 0.3
    ewma_k: float = 3.0
    min_relative_change: float = 0.2  # ignore anomalies smaller than 20% of the baseline (false-positive suppression)
    direction: str = "high"  # high, low, both


def _relevant(value: float, center: float, cfg: DetectorConfig) -> bool:
    if center == 0:
        return value != 0
    return abs(value - center) / abs(center) >= cfg.min_relative_change


def _dir_ok(diff: float, cfg: DetectorConfig) -> bool:
    return cfg.direction == "both" or (cfg.direction == "high" and diff > 0) or (cfg.direction == "low" and diff < 0)


def zscore(metric: str, baseline: Sequence[float], value: float, cfg: DetectorConfig | None = None) -> Anomaly | None:
    c = cfg or DetectorConfig()
    if len(baseline) < c.min_samples:
        return None
    arr = np.asarray(baseline, dtype=float)
    mu, sd = float(arr.mean()), float(arr.std(ddof=1)) if len(arr) > 1 else 0.0
    if sd == 0:
        return None
    z = (value - mu) / sd
    if abs(z) >= c.zscore and _dir_ok(z, c) and _relevant(value, mu, c):
        return Anomaly(
            metric,
            value,
            "z-score",
            z,
            c.zscore,
            "high" if z > 0 else "low",
            len(arr),
            mu,
            sd,
            f"{value:.4g} is {abs(z):.1f} standard deviations {'above' if z > 0 else 'below'} the mean {mu:.4g}",
        )
    return None


def modified_zscore(
    metric: str, baseline: Sequence[float], value: float, cfg: DetectorConfig | None = None
) -> Anomaly | None:
    c = cfg or DetectorConfig()
    if len(baseline) < c.min_samples:
        return None
    arr = np.asarray(baseline, dtype=float)
    med = float(np.median(arr))
    mad = float(np.median(np.abs(arr - med)))
    if mad == 0:
        mean_ad = float(np.mean(np.abs(arr - med)))
        if mean_ad == 0:
            # constant baseline: any relevant deviation is anomalous, with an unbounded score
            if value != med and _dir_ok(value - med, c) and _relevant(value, med, c):
                return Anomaly(
                    metric,
                    value,
                    "modified-z-score",
                    math.copysign(math.inf, value - med),
                    c.modified_zscore,
                    "high" if value > med else "low",
                    len(arr),
                    med,
                    0.0,
                    f"{value:.4g} differs from a constant baseline of {med:.4g} over {len(arr)} runs",
                )
            return None
        score = (value - med) / (1.253314 * mean_ad)
    else:
        score = 0.6745 * (value - med) / mad
    if abs(score) >= c.modified_zscore and _dir_ok(score, c) and _relevant(value, med, c):
        return Anomaly(
            metric,
            value,
            "modified-z-score",
            score,
            c.modified_zscore,
            "high" if score > 0 else "low",
            len(arr),
            med,
            mad,
            f"{value:.4g} has modified z-score {score:.1f} against median {med:.4g} (MAD {mad:.4g})",
        )
    return None


def iqr(metric: str, baseline: Sequence[float], value: float, cfg: DetectorConfig | None = None) -> Anomaly | None:
    c = cfg or DetectorConfig()
    if len(baseline) < max(4, c.min_samples):
        return None
    q1, q3 = (float(x) for x in np.percentile(baseline, [25, 75]))
    spread = q3 - q1
    lo, hi = q1 - c.iqr_k * spread, q3 + c.iqr_k * spread
    med = float(np.median(baseline))
    if value > hi and _dir_ok(1, c) and _relevant(value, med, c):
        return Anomaly(
            metric,
            value,
            "iqr",
            (value - q3) / spread if spread else math.inf,
            c.iqr_k,
            "high",
            len(baseline),
            med,
            spread,
            f"{value:.4g} is above Q3 + {c.iqr_k}*IQR = {hi:.4g}",
        )
    if value < lo and _dir_ok(-1, c) and _relevant(value, med, c):
        return Anomaly(
            metric,
            value,
            "iqr",
            (q1 - value) / spread if spread else math.inf,
            c.iqr_k,
            "low",
            len(baseline),
            med,
            spread,
            f"{value:.4g} is below Q1 - {c.iqr_k}*IQR = {lo:.4g}",
        )
    return None


def ewma_anomalies(metric: str, series: Sequence[float], cfg: DetectorConfig | None = None) -> list[Anomaly]:
    """Points that deviate from the exponentially weighted moving average of the preceding points."""
    c = cfg or DetectorConfig()
    out: list[Anomaly] = []
    if len(series) <= c.min_samples:
        return out
    smooth = ewma(series, c.ewma_alpha)
    resid = [series[i] - smooth[i - 1] for i in range(1, len(series))]
    for i in range(c.min_samples, len(series)):
        window = resid[max(0, i - 1 - 50) : i - 1]
        if len(window) < c.min_samples:
            continue
        # spread floor: a perfectly flat history still lets a large jump count as anomalous
        sd = max(float(np.std(window)), 0.01 * abs(smooth[i - 1]), 1e-9)
        r = series[i] - smooth[i - 1]
        if abs(r) >= c.ewma_k * sd and _dir_ok(r, c) and _relevant(series[i], smooth[i - 1], c):
            out.append(
                Anomaly(
                    metric,
                    float(series[i]),
                    "ewma",
                    r / sd,
                    c.ewma_k,
                    "high" if r > 0 else "low",
                    i,
                    smooth[i - 1],
                    sd,
                    f"point {i} deviates {abs(r / sd):.1f} sigma from the EWMA {smooth[i - 1]:.4g}",
                    index=i,
                )
            )
    return out


@dataclass
class ChangePoint:
    index: int
    before_mean: float
    after_mean: float
    cost_reduction: float


def change_points(
    series: Sequence[float], *, min_size: int = 3, penalty: float | None = None, max_points: int = 5
) -> list[ChangePoint]:
    """Binary segmentation on squared error (mean shifts). Penalty defaults to 2*log(n)*variance."""
    x = np.asarray(series, dtype=float)
    n = len(x)
    if n < 2 * min_size:
        return []
    var = float(np.var(x)) or 1.0
    pen = penalty if penalty is not None else 2 * math.log(n) * var
    found: list[ChangePoint] = []

    def cost(seg: np.ndarray) -> float:
        return float(((seg - seg.mean()) ** 2).sum()) if len(seg) else 0.0

    segments = [(0, n)]
    while segments and len(found) < max_points:
        best = None
        for a, b in segments:
            seg = x[a:b]
            if len(seg) < 2 * min_size:
                continue
            total = cost(seg)
            for k in range(a + min_size, b - min_size + 1):
                gain = total - cost(x[a:k]) - cost(x[k:b])
                if gain > pen and (best is None or gain > best[0]):
                    best = (gain, a, k, b)
        if best is None:
            break
        gain, a, k, b = best
        found.append(ChangePoint(k, float(x[a:k].mean()), float(x[k:b].mean()), gain))
        segments.remove((a, b))
        segments += [(a, k), (k, b)]
    return sorted(found, key=lambda c: c.index)


def seasonal_baseline(
    values: Sequence[float], timestamps_ms: Sequence[int], at_ms: int, *, bucket: str = "hour-of-week"
) -> list[float]:
    """Baseline values from the same hour of week (or hour of day) as ``at_ms``."""

    def key(ms: int) -> tuple[int, ...]:
        dt = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
        return (dt.weekday(), dt.hour) if bucket == "hour-of-week" else (dt.hour,)

    k = key(at_ms)
    return [v for v, t in zip(values, timestamps_ms, strict=False) if key(t) == k]


@dataclass
class AnomalyReport:
    anomalies: list[Anomaly] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"anomalies": [a.to_dict() for a in self.anomalies], "skipped": self.skipped}


def detect(
    metric: str,
    baseline: Sequence[float],
    value: float,
    *,
    methods: Sequence[str] = ("modified-z-score", "iqr"),
    cfg: DetectorConfig | None = None,
) -> Anomaly | None:
    """First anomaly found by the methods in order (robust methods first by default)."""
    fns = {"z-score": zscore, "modified-z-score": modified_zscore, "iqr": iqr}
    for m in methods:
        a = fns[m](metric, baseline, value, cfg)
        if a is not None:
            return a
    return None


def isolation_forest(
    rows: Sequence[Sequence[float]], *, contamination: float = 0.05, random_state: int = 7
) -> list[float]:  # pragma: no cover - optional
    """Anomaly scores (higher = more anomalous) per row. Needs scikit-learn ([ml] extra)."""
    try:
        from sklearn.ensemble import IsolationForest
    except ImportError as exc:
        raise OptionalDependencyError("Isolation Forest anomaly detection", "ml", "scikit-learn") from exc
    model = IsolationForest(contamination=contamination, random_state=random_state)
    arr = np.asarray(rows, dtype=float)
    model.fit(arr)
    return [float(-s) for s in model.score_samples(arr)]
