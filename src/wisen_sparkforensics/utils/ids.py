"""Identifiers."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone


def new_investigation_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"INV-{stamp}-{secrets.token_hex(4)}"


def incident_id_for(app_id: str | None, attempt: str | None, scope: str, target: str | None, salt: str = "") -> str:
    """Stable incident id: the same application and scope give the same id (deduplication)."""
    base = f"{app_id or 'unknown'}|{attempt or ''}|{scope}|{target or ''}|{salt}"
    return "INC-" + hashlib.sha256(base.encode()).hexdigest()[:12].upper()


def short_hash(*parts: object, length: int = 10) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:length]
