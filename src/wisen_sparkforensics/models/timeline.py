"""Timeline records."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from .common import Severity, TimestampQuality


class TimelineEvent(BaseModel):
    id: str
    time_ms: int | None
    end_ms: int | None = None
    kind: str  # application-start, job-start, stage-submitted, task-failed, executor-removed, gc-pause...
    lane: str = "application"  # application, driver, jobs, stages, executor:<id>, sql, streaming, gc, platform
    label: str
    severity: Severity = Severity.INFO
    quality: TimestampQuality = TimestampQuality.OBSERVED
    clock: str = "driver"
    components: dict[str, str] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    order: int = 0  # position for events without a timestamp (source order), never a fabricated time
    attributes: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_failure(self) -> bool:
        return self.severity.rank >= Severity.HIGH.rank


class TimelineGap(BaseModel):
    start_ms: int
    end_ms: int
    lane: str = "application"
    description: str = ""

    @property
    def duration_ms(self) -> int:
        return self.end_ms - self.start_ms


class CriticalPathStep(BaseModel):
    node: str
    label: str
    start_ms: int | None
    end_ms: int | None
    duration_ms: float | None


class Timeline(BaseModel):
    events: list[TimelineEvent] = Field(default_factory=list)
    gaps: list[TimelineGap] = Field(default_factory=list)
    critical_path: list[CriticalPathStep] = Field(default_factory=list)
    clock_offsets_ms: dict[str, float] = Field(default_factory=dict)  # clock -> estimated offset vs driver
    dropped_events: int = 0
    notes: list[str] = Field(default_factory=list)

    @property
    def start_ms(self) -> int | None:
        times = [e.time_ms for e in self.events if e.time_ms is not None]
        return min(times) if times else None

    @property
    def end_ms(self) -> int | None:
        times = [e.end_ms or e.time_ms for e in self.events if (e.end_ms or e.time_ms) is not None]
        return max(t for t in times if t is not None) if times else None

    def filter(
        self,
        *,
        kinds: set[str] | None = None,
        lanes: set[str] | None = None,
        min_severity: Severity | None = None,
        start_ms: int | None = None,
        end_ms: int | None = None,
        component: tuple[str, str] | None = None,
    ) -> Timeline:
        out = []
        for e in self.events:
            if kinds and e.kind not in kinds:
                continue
            if lanes and not any(e.lane == lane or e.lane.startswith(lane + ":") for lane in lanes):
                continue
            if min_severity and e.severity.rank < min_severity.rank:
                continue
            if start_ms is not None and (e.time_ms is None or e.time_ms < start_ms):
                continue
            if end_ms is not None and (e.time_ms is None or e.time_ms > end_ms):
                continue
            if component and e.components.get(component[0]) != component[1]:
                continue
            out.append(e)
        return Timeline(events=out, clock_offsets_ms=self.clock_offsets_ms, notes=self.notes)
