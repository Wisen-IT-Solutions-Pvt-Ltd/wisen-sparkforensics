"""Investigate through the Spark REST API (History Server or a live UI), read-only GET requests only.

To keep this example self-contained it serves a recorded Spark 4.0.5 REST snapshot through an
in-process transport. Against a real server drop ``rest_transport`` and pass its URL.
"""

import httpx

from _common import FIXTURES
from wisen_sparkforensics import SparkForensics

SNAP = FIXTURES / "rest" / "4.0.5"
APP_ID = (SNAP / "APP_ID").read_text().strip()
ROUTES = {
    "": "application.json",
    "/environment": "environment.json",
    "/jobs": "jobs.json",
    "/stages": "stages.json",
    "/allexecutors": "allexecutors.json",
    "/sql": "sql.json",
}


def recorded(request: httpx.Request) -> httpx.Response:
    assert request.method == "GET"  # the client never writes
    suffix = request.url.path.removeprefix(f"/api/v1/applications/{APP_ID}")
    if suffix in ROUTES:
        return httpx.Response(200, text=(SNAP / ROUTES[suffix]).read_text(encoding="utf-8"))
    if "/taskList" in suffix:
        sid, att = suffix.split("/stages/")[1].split("/")[:2]
        f = SNAP / f"tasks-{sid}-{att}.json"
        return httpx.Response(200, text=f.read_text(encoding="utf-8") if f.exists() else "[]")
    return httpx.Response(404)


forensics = SparkForensics(history_server="http://history-server:18080", rest_transport=httpx.MockTransport(recorded))
incident = forensics.investigate(APP_ID)
incident.summary()
print([lim.message for lim in incident.limitations])
