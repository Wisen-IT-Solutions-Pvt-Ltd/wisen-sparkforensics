"""Recommendations come with risk, complexity, expected effect and how to verify the fix."""

from _common import SYN
from wisen_sparkforensics import EventLogInvestigator

d = SYN / "container-memory-kill"
incident = EventLogInvestigator().investigate(d / "eventlog.jsonl", platform=d / "yarn-app.json")
for rec in incident.recommendations[:3]:
    print(f"\n{rec.title}  (risk {rec.risk.value}, complexity {rec.complexity.value})")
    print("  proposal:", rec.proposal)
    print("  expected effect:", rec.expected_effect)
    print("  rollback:", rec.rollback)
    print("  verify:", rec.verification)
