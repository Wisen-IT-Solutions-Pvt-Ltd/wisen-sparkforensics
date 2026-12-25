"""Investigation sessions: identifiers, scope, checkpoints, resumption, cancellation, time budget."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..exceptions import InvestigationCancelledError, InvestigationTimeoutError
from ..models.common import Mode, Scope
from ..utils.ids import new_investigation_id

STAGES = ("collect", "evidence", "rules", "root-cause", "classify", "report")


@dataclass
class Checkpoint:
    stage: str
    at: str
    data: dict[str, Any] = field(default_factory=dict)


class InvestigationSession:
    """Tracks one investigation. Thread-safe cancellation; optional checkpoint directory.

    Checkpoints record which stages finished and the sources collected so a resumed session
    can skip completed collection; results themselves are recomputed (they are cheap compared
    with reading large logs, and recomputing avoids trusting stale partial state).
    """

    def __init__(
        self,
        *,
        scope: Scope = Scope.APPLICATION,
        target: str | None = None,
        mode: Mode = Mode.OFFLINE,
        timeout_s: float | None = None,
        checkpoint_dir: str | Path | None = None,
        investigation_id: str | None = None,
    ) -> None:
        self.id = investigation_id or new_investigation_id()
        self.scope = scope
        self.target = target
        self.mode = mode
        self.timeout_s = timeout_s
        self.started = time.monotonic()
        self.started_at = datetime.now(timezone.utc)
        self._cancel = threading.Event()
        self.checkpoints: list[Checkpoint] = []
        self.dir = Path(checkpoint_dir) if checkpoint_dir else None
        self.notes: list[str] = []

    # ------------------------------------------------------------------ control
    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    @property
    def elapsed_s(self) -> float:
        return time.monotonic() - self.started

    def expired(self) -> bool:
        return self.timeout_s is not None and self.elapsed_s >= self.timeout_s

    def check(self) -> None:
        if self.cancelled:
            raise InvestigationCancelledError(f"investigation {self.id} was cancelled")
        if self.expired():
            raise InvestigationTimeoutError(f"investigation {self.id} exceeded {self.timeout_s} s")

    def deadline_reached(self) -> bool:
        """Callback for long loops (the parser stops early instead of raising)."""
        return self.cancelled or self.expired()

    # ------------------------------------------------------------------ checkpoints
    def checkpoint(self, stage: str, **data: Any) -> None:
        cp = Checkpoint(stage, datetime.now(timezone.utc).isoformat(), data)
        self.checkpoints.append(cp)
        if self.dir is not None:
            self.dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "id": self.id,
                "scope": self.scope.value,
                "target": self.target,
                "mode": self.mode.value,
                "checkpoints": [c.__dict__ for c in self.checkpoints],
            }
            (self.dir / f"{self.id}.checkpoint.json").write_text(
                json.dumps(payload, indent=1, default=str), encoding="utf-8"
            )

    def completed(self, stage: str) -> bool:
        return any(c.stage == stage for c in self.checkpoints)

    @classmethod
    def resume(cls, path: str | Path, **kwargs: Any) -> InvestigationSession:
        p = Path(path)
        doc = json.loads(p.read_text(encoding="utf-8"))
        s = cls(
            scope=Scope(doc.get("scope", "application")),
            target=doc.get("target"),
            mode=Mode(doc.get("mode", "offline")),
            investigation_id=doc["id"],
            checkpoint_dir=p.parent,
            **kwargs,
        )
        s.checkpoints = [Checkpoint(c["stage"], c["at"], c.get("data", {})) for c in doc.get("checkpoints", [])]
        s.notes.append(f"resumed from {p.name} after stage(s) {', '.join(c.stage for c in s.checkpoints)}")
        return s
