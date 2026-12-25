"""Outbound notifications (Slack, Microsoft Teams, generic webhooks, email). Off unless configured.

Payloads carry the incident summary only: id, title, category, severity, status, top
hypothesis title and confidence, signature and counts. Evidence, logs, stack traces and
configuration values are never included.
"""

from __future__ import annotations

import json
import smtplib
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse

import httpx

from ..exceptions import ConfigurationError, NotificationError
from ..models.common import Severity
from ..models.incident import Incident


def incident_payload(inc: Incident, *, event: str = "investigation-complete") -> dict[str, Any]:
    top = inc.top_hypothesis
    return {
        "event": event,
        "incident_id": inc.id,
        "title": inc.title,
        "application_id": inc.application_id,
        "status": inc.status.value,
        "category": inc.classification.primary,
        "severity": inc.classification.severity.value,
        "impact": inc.classification.impact_summary,
        "top_hypothesis": {"title": top.title, "status": top.status.value, "confidence": top.confidence}
        if top
        else None,
        "signature": inc.failure_signature,
        "recurring": bool(inc.similar_incidents),
        "findings": len(inc.findings),
    }


@dataclass
class NotificationPolicy:
    min_severity: Severity = Severity.HIGH
    dedupe_window_s: float = 3600.0  # same signature + event within this window is sent once
    max_per_hour: int = 20
    suppress_windows: list[tuple[int, int]] = field(default_factory=list)  # UTC hours [start, end) when nothing is sent
    notify_recurring: bool = True


class Notifier:
    def __init__(
        self,
        sender: Callable[[dict[str, Any]], None],
        *,
        policy: NotificationPolicy | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sender = sender
        self.policy = policy or NotificationPolicy()
        self.clock = clock
        self._sent: dict[str, float] = {}
        self._times: list[float] = []

    def decide(self, inc: Incident, event: str = "investigation-complete") -> str | None:
        """Returns the reason a notification would be skipped, or None if it would be sent."""
        p = self.policy
        now = self.clock()
        if inc.classification.severity.rank < p.min_severity.rank and not (
            p.notify_recurring and inc.similar_incidents
        ):
            return f"severity {inc.classification.severity.value} below {p.min_severity.value}"
        hour = time.gmtime(now).tm_hour
        for a, b in p.suppress_windows:
            if (a <= hour < b) if a < b else (hour >= a or hour < b):
                return f"inside suppression window {a}-{b} UTC"
        key = f"{event}:{inc.failure_signature or inc.id}"
        if now - self._sent.get(key, -1e18) < p.dedupe_window_s:
            return "duplicate within the deduplication window"
        self._times = [t for t in self._times if now - t < 3600]
        if len(self._times) >= p.max_per_hour:
            return "rate limit reached"
        return None

    def notify(self, inc: Incident, event: str = "investigation-complete") -> bool:
        reason = self.decide(inc, event)
        if reason is not None:
            return False
        self.sender(incident_payload(inc, event=event))
        now = self.clock()
        self._sent[f"{event}:{inc.failure_signature or inc.id}"] = now
        self._times.append(now)
        return True


def _check_url(url: str, *, allow_http: bool) -> str:
    p = urlparse(url)
    if p.scheme != "https" and not (allow_http and p.scheme == "http"):
        raise ConfigurationError(f"notification URL must be https: {url!r}")
    return url


def webhook_sender(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    allow_http: bool = False,
    timeout: float = 10.0,
    transport: httpx.BaseTransport | None = None,
) -> Callable[[dict[str, Any]], None]:
    target = _check_url(url, allow_http=allow_http)

    def send(payload: dict[str, Any]) -> None:
        try:
            with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False) as client:
                r = client.post(target, json=payload, headers=headers or {})
        except httpx.HTTPError as exc:
            raise NotificationError(f"webhook delivery failed: {exc}") from exc
        if r.status_code >= 400:
            raise NotificationError(f"webhook returned HTTP {r.status_code}")

    return send


def slack_sender(webhook_url: str, **kw: Any) -> Callable[[dict[str, Any]], None]:
    base = webhook_sender(webhook_url, **kw)

    def send(p: dict[str, Any]) -> None:
        top = p["top_hypothesis"]
        text = (
            f"*{p['severity'].upper()}* Spark incident `{p['incident_id']}`: {p['title']}\n"
            f"Category: {p['category']} | status: {p['status']} | impact: {p['impact']}"
            + (f"\nTop hypothesis: {top['title']} ({top['status']}, {top['confidence']:.0%})" if top else "")
        )
        base({"text": text})

    return send


def teams_sender(webhook_url: str, **kw: Any) -> Callable[[dict[str, Any]], None]:
    base = webhook_sender(webhook_url, **kw)

    def send(p: dict[str, Any]) -> None:
        top = p["top_hypothesis"]
        base(
            {
                "type": "message",
                "attachments": [
                    {
                        "contentType": "application/vnd.microsoft.card.adaptive",
                        "content": {
                            "type": "AdaptiveCard",
                            "version": "1.4",
                            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                            "body": [
                                {
                                    "type": "TextBlock",
                                    "weight": "Bolder",
                                    "text": f"{p['severity'].upper()}: {p['title']}",
                                    "wrap": True,
                                },
                                {
                                    "type": "FactSet",
                                    "facts": [
                                        {"title": "Incident", "value": p["incident_id"]},
                                        {"title": "Category", "value": p["category"]},
                                        {"title": "Impact", "value": p["impact"]},
                                        {
                                            "title": "Top hypothesis",
                                            "value": f"{top['title']} ({top['confidence']:.0%})"
                                            if top
                                            else "inconclusive",
                                        },
                                    ],
                                },
                            ],
                        },
                    }
                ],
            }
        )

    return send


def email_sender(
    *,
    host: str,
    port: int = 587,
    sender: str,
    recipients: list[str],
    username: str | None = None,
    password_env: str | None = None,
    starttls: bool = True,
) -> Callable[[dict[str, Any]], None]:  # pragma: no cover - needs SMTP
    import os

    def send(p: dict[str, Any]) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[{p['severity'].upper()}] Spark incident {p['incident_id']}: {p['title']}"[:200]
        msg["From"] = sender
        msg["To"] = ", ".join(recipients)
        msg.set_content(json.dumps(p, indent=2))
        try:
            with smtplib.SMTP(host, port, timeout=30) as s:
                if starttls:
                    s.starttls()
                if username:
                    s.login(username, os.environ.get(password_env or "", ""))
                s.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            raise NotificationError(f"email delivery failed: {exc}") from exc

    return send
