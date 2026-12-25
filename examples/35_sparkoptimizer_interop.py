"""Hand an incident to wisen-sparkoptimizer (performance tuning) through a neutral JSON interchange."""

import json

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.integrations.sparkoptimizer import write_interchange

incident = EventLogInvestigator().investigate(REAL / "skew.jsonl.gz")
path = write_interchange(incident, OUT / "skew-interchange.json")
doc = json.loads(path.read_text(encoding="utf-8"))
print("wrote", path)
print({k: (v if not isinstance(v, list | dict) else f"{len(v)} item(s)") for k, v in doc.items()})
