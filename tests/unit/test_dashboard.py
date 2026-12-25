from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from conftest import FIXTURES  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from builders import OOM_TRACE, simple_app  # noqa: E402
from wisen_sparkforensics.config import ForensicsConfig  # noqa: E402
from wisen_sparkforensics.dashboard.app import STATIC, check_binding, create_app  # noqa: E402
from wisen_sparkforensics.exceptions import ConfigurationError  # noqa: E402
from wisen_sparkforensics.forensics import EventLogInvestigator  # noqa: E402
from wisen_sparkforensics.knowledgebase import IncidentKnowledgeBase  # noqa: E402


@pytest.fixture()
def incident(tmp_path: Path):  # type: ignore[no-untyped-def]
    d = FIXTURES / "synthetic" / "container-memory-kill"
    return EventLogInvestigator().investigate(d / "eventlog.jsonl", platform=[d / "yarn-app.json"])


def client(incident, tmp_path: Path, token: str | None = None) -> TestClient:  # type: ignore[no-untyped-def]
    kb = tmp_path / "kb.db"
    with IncidentKnowledgeBase(kb) as k:
        k.add(
            EventLogInvestigator().investigate(simple_app(failure_text=OOM_TRACE, ok=False).write(tmp_path / "a.json"))
        )
    cfg = ForensicsConfig()
    cfg.dashboard.auth_token = token
    return TestClient(create_app(cfg, kb_path=kb, incidents=[incident]))


def test_views_and_security_headers(incident, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    c = client(incident, tmp_path)
    r = c.get("/")
    assert r.status_code == 200 and "app.js" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    lst = c.get("/api/incidents").json()
    assert {x["source"] for x in lst} == {"loaded", "knowledge-base"}
    iid = incident.id
    assert c.get(f"/api/incidents/{iid}").json()["report"]["hypotheses"][0]["title"]
    assert c.get(f"/api/incidents/{iid}/timeline").json()["events"]
    ev = c.get(f"/api/incidents/{iid}/evidence", params={"q": "memory"}).json()
    assert ev["total"] >= 1 and all(r["integrity_ok"] for r in ev["records"])
    assert c.get(f"/api/incidents/{iid}/evidence", params={"source": "bogus"}).status_code == 400
    ex = c.get(f"/api/incidents/{iid}/executors").json()["executors"]
    assert any(e["removal_kind"] == "container-memory-kill" for e in ex)
    assert "config" in c.get(f"/api/incidents/{iid}/memory").json()
    assert c.get(f"/api/incidents/{iid}/graph").json()["propagation"]
    assert c.get(f"/api/incidents/{iid}/comparison").status_code == 200
    assert c.get("/api/kb/search", params={"q": "heap"}).json()
    assert isinstance(c.get(f"/api/kb/similar/{iid}").json(), list)
    assert c.get("/api/kb/recurring").status_code == 200
    assert c.get("/api/incidents/INC-NOPE").status_code == 404
    assert c.post("/api/incidents").status_code == 405  # read-only API


def test_token_required_when_configured(incident, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    c = client(incident, tmp_path, token="a-long-enough-test-token")
    assert c.get("/api/incidents").status_code == 401
    assert c.get("/api/incidents", headers={"Authorization": "Bearer a-long-enough-test-token"}).status_code == 200


def test_remote_binding_needs_explicit_opt_in_and_token() -> None:
    cfg = ForensicsConfig()
    check_binding(cfg)
    cfg.dashboard.host = "0.0.0.0"  # noqa: S104 - the point of the test
    with pytest.raises(ConfigurationError):
        check_binding(cfg)
    cfg.dashboard.allow_remote = True
    with pytest.raises(ConfigurationError):
        check_binding(cfg)
    cfg.dashboard.auth_token = "x" * 32
    check_binding(cfg)


def test_frontend_never_uses_inner_html() -> None:
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js.replace("never innerHTML", "") and "eval(" not in js
