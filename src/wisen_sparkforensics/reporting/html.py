"""Self-contained HTML reports (no external scripts, fonts or styles). All values are escaped."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..models.common import Severity
from ..models.incident import Incident
from ..models.timeline import Timeline
from .report import SECTIONS, build_report

_ENV = Environment(
    loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
    autoescape=select_autoescape(default=True, default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)
_COLORS = {"critical": "#b3261e", "high": "#d9480f", "medium": "#e8a400", "low": "#2f7bbf", "info": "#8a8f98"}


def svg_timeline(tl: Timeline, *, width: int = 1100, max_lanes: int = 24, max_events: int = 1500) -> dict[str, Any]:
    """Precomputed geometry for an inline SVG timeline (lanes x time)."""
    evs = [e for e in tl.events if e.time_ms is not None][:max_events]
    if not evs:
        return {"lanes": [], "items": [], "height": 0, "width": width, "ticks": []}
    start = min(e.time_ms for e in evs if e.time_ms is not None)
    end = max((e.end_ms or e.time_ms or start) for e in evs)
    span = max(1, end - start)
    lane_names: list[str] = []
    for e in evs:
        if e.lane not in lane_names and len(lane_names) < max_lanes:
            lane_names.append(e.lane)
    left, lane_h = 160, 22
    plot_w = width - left - 20
    items = []
    for e in evs:
        if e.lane not in lane_names:
            continue
        y = 30 + lane_names.index(e.lane) * lane_h
        x = left + ((e.time_ms or start) - start) / span * plot_w
        w = max(2.0, ((e.end_ms - e.time_ms) / span * plot_w) if e.end_ms and e.time_ms else 2.0)
        items.append(
            {
                "x": round(x, 1),
                "y": y,
                "w": round(min(w, width - 20 - x), 1),
                "color": _COLORS[e.severity.value],
                "title": f"{e.label} ({e.quality.value})",
                "point": not e.end_ms,
                "dashed": e.quality.value != "observed",
            }
        )
    ticks = []
    for i in range(6):
        t = start + span * i / 5
        ticks.append({"x": round(left + plot_w * i / 5, 1), "label": f"+{(t - start) / 1000:.0f}s"})
    return {
        "lanes": [{"name": n, "y": 30 + i * lane_h} for i, n in enumerate(lane_names)],
        "items": items,
        "height": 40 + len(lane_names) * lane_h,
        "width": width,
        "ticks": ticks,
        "left": left,
    }


def render_incident_html(inc: Incident) -> str:
    r = build_report(inc)
    return _ENV.get_template("report.html.j2").render(
        r=r, sections=SECTIONS, svg=svg_timeline(inc.timeline), colors=_COLORS, severity=Severity
    )


def render_timeline_html(tl: Timeline) -> str:
    return _ENV.get_template("timeline.html.j2").render(svg=svg_timeline(tl), notes=tl.notes, count=len(tl.events))
