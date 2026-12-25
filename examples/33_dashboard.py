"""The local dashboard (``[dashboard]`` extra). Binds to 127.0.0.1 by default.

Run with ``--serve`` to start it; without the flag this example calls its API in-process.
"""

import sys

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator, ForensicsConfig, IncidentKnowledgeBase
from wisen_sparkforensics.dashboard.app import create_app

kb_path = OUT / "dashboard.db"
kb_path.unlink(missing_ok=True)
with IncidentKnowledgeBase(kb_path) as kb:
    kb.add(EventLogInvestigator().investigate(REAL / "worker-crash.jsonl.gz"))

app = create_app(ForensicsConfig(), kb_path=kb_path)
if "--serve" in sys.argv:
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8765)
else:
    from fastapi.testclient import TestClient

    client = TestClient(app)
    incidents = client.get("/api/incidents").json()
    print("incidents:", [(i["id"], i["title"][:50]) for i in incidents])
    print("content-security-policy:", client.get("/").headers.get("content-security-policy"))
