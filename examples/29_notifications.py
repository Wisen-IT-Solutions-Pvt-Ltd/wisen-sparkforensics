"""Alerting with deduplication, rate limits and quiet hours. Payloads carry no raw evidence.

The sender here prints; ``webhook_sender``, ``slack_sender``, ``teams_sender`` and ``email_sender``
send for real (HTTPS only) when you configure them.
"""

import json

from _common import REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.models.common import Severity
from wisen_sparkforensics.observability import NotificationPolicy, Notifier

incident = EventLogInvestigator().investigate(REAL / "worker-crash.jsonl.gz")
notifier = Notifier(
    lambda payload: print(json.dumps(payload, indent=2)),
    policy=NotificationPolicy(min_severity=Severity.HIGH, max_per_hour=5),
)
print("sent:", notifier.notify(incident))
print("sent again:", notifier.notify(incident), "->", notifier.decide(incident))
