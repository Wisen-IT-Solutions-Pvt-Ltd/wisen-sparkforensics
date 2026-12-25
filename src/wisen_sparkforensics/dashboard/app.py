"""Local, read-only investigation dashboard (``[dashboard]`` extra).

Binds to 127.0.0.1. Binding elsewhere needs ``dashboard.allow_remote: true`` **and** an auth token;
the token is then required on every API request (``Authorization: Bearer <token>``). The API has
no write endpoints, sends no data anywhere, and serves only incidents you load or the local
knowledge base.
"""

import hmac
import ipaddress
import json
from pathlib import Path
from typing import Any

from ..config import ForensicsConfig
from ..exceptions import ConfigurationError, OptionalDependencyError
from ..models.incident import Incident

STATIC = Path(__file__).parent / "static"


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_binding(cfg: ForensicsConfig) -> None:
    d = cfg.dashboard
    if not _is_loopback(d.host):
        if not d.allow_remote:
            raise ConfigurationError(
                f"refusing to bind the dashboard to {d.host}: set dashboard.allow_remote: true and an auth token"
            )
        if not d.auth_token or len(d.auth_token) < 16:
            raise ConfigurationError("remote dashboard access needs dashboard.auth_token (at least 16 characters)")


class IncidentSource:
    def __init__(self, kb_path: Path | None = None, incidents: list[Incident] | None = None) -> None:
        self.kb_path = kb_path
        self.loaded = {i.id: i for i in incidents or []}

    def kb(self) -> Any:
        if self.kb_path is None or not Path(self.kb_path).exists():
            return None
        from ..knowledgebase import IncidentKnowledgeBase

        return IncidentKnowledgeBase(self.kb_path)

    def list(self) -> list[dict[str, Any]]:
        rows = [
            {
                "id": i.id,
                "title": i.title,
                "created_at": i.created_at.isoformat(),
                "severity": i.classification.severity.value,
                "category": i.classification.primary,
                "status": i.status.value,
                "resolution_status": i.resolution_status,
                "source": "loaded",
            }
            for i in self.loaded.values()
        ]
        kb = self.kb()
        if kb is not None:
            with kb:
                rows += [
                    {**r.to_dict(), "source": "knowledge-base"}
                    for r in kb.list_incidents(limit=500)
                    if r.id not in self.loaded
                ]
        return rows

    def get(self, incident_id: str) -> Incident | None:
        if incident_id in self.loaded:
            return self.loaded[incident_id]
        kb = self.kb()
        if kb is None:
            return None
        with kb:
            inc: Incident | None = kb.load_incident(incident_id)
            return inc


def create_app(
    cfg: ForensicsConfig | None = None, *, kb_path: Path | None = None, incidents: list[Incident] | None = None
) -> Any:
    try:
        from fastapi import Depends, FastAPI, HTTPException, Request
        from fastapi.responses import FileResponse, JSONResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:
        raise OptionalDependencyError("The dashboard", "dashboard", "fastapi") from exc
    config = cfg or ForensicsConfig()
    check_binding(config)
    token = config.dashboard.auth_token
    src = IncidentSource(kb_path, incidents)
    app = FastAPI(title="wisen-sparkforensics dashboard", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Any:
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def auth(request: Request) -> None:
        if token is None:
            return
        got = request.headers.get("authorization", "")
        if not hmac.compare_digest(got.encode(), f"Bearer {token}".encode()):
            raise HTTPException(status_code=401, detail="missing or invalid token")

    def incident(incident_id: str) -> Incident:
        inc = src.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return inc

    def dump(x: Any) -> Any:
        return json.loads(x.model_dump_json()) if hasattr(x, "model_dump_json") else x

    @app.get("/")
    def index() -> Any:
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "auth": token is not None}

    @app.get("/api/incidents", dependencies=[Depends(auth)])
    def list_incidents() -> list[dict[str, Any]]:
        return src.list()

    @app.get("/api/incidents/{incident_id}", dependencies=[Depends(auth)])
    def get_incident(incident_id: str) -> Any:
        inc = incident(incident_id)
        from ..reporting.report import build_report

        r = build_report(inc)
        return {
            "report": r,
            "hypotheses": [dump(h) for h in inc.hypotheses],
            "coverage": [dump(c) for c in inc.coverage],
            "recommendations": [dump(x) for x in inc.recommendations],
            "id": inc.id,
        }

    @app.get("/api/incidents/{incident_id}/timeline", dependencies=[Depends(auth)])
    def timeline(incident_id: str, lane: str | None = None, min_severity: str | None = None, limit: int = 3000) -> Any:
        from ..models.common import Severity

        tl = incident(incident_id).timeline
        if lane or min_severity:
            tl = tl.filter(
                lanes={lane} if lane else None, min_severity=Severity(min_severity) if min_severity else None
            )
        return {
            "events": [dump(e) for e in tl.events[:limit]],
            "gaps": [dump(g) for g in tl.gaps],
            "critical_path": [dump(s) for s in tl.critical_path],
            "notes": tl.notes,
        }

    @app.get("/api/incidents/{incident_id}/evidence", dependencies=[Depends(auth)])
    def evidence(
        incident_id: str, q: str | None = None, source: str | None = None, category: str | None = None, limit: int = 500
    ) -> Any:
        from ..evidence.store import EvidenceStore
        from ..models.common import SourceType

        inc = incident(incident_id)
        store = EvidenceStore(inc.investigation_id)
        for e in inc.evidence:
            store.add(e)
        try:
            st = SourceType(source) if source else None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="unknown source type") from exc
        recs = store.filter(text=q, source_type=st, category=category)
        return {
            "total": len(recs),
            "records": [dump(e) | {"integrity_ok": e.verify()} for e in recs[:limit]],
            "sources": sorted({e.source_type.value for e in inc.evidence}),
            "categories": sorted({e.category for e in inc.evidence}),
        }

    @app.get("/api/incidents/{incident_id}/executors", dependencies=[Depends(auth)])
    def executors(incident_id: str) -> Any:
        inc = incident(incident_id)
        if inc.execution is None:
            return {"executors": [], "note": "the incident has no execution model"}
        from ..analyzers.executor import analyze_executors

        a = analyze_executors(inc.execution)
        rows = []
        for v in a.views.values():
            e = v.executor
            rows.append(
                {
                    "id": e.executor_id,
                    "host": e.host,
                    "cores": e.cores,
                    "added_ms": e.added_ms,
                    "removed_ms": e.removed_ms,
                    "removed_reason": e.removed_reason,
                    "removal_kind": v.removal.kind if v.removal else None,
                    "expected": v.removal.expected if v.removal else None,
                    "tasks": e.tasks_ended,
                    "failed": e.tasks_failed,
                    "lost_tasks": v.lost_tasks,
                    "gc_ratio": v.gc_ratio,
                    "heap_peak": v.heap_peak,
                    "python_rss_peak": v.python_rss_peak,
                }
            )
        return {"executors": rows, "summary": a.to_dict()}

    @app.get("/api/incidents/{incident_id}/memory", dependencies=[Depends(auth)])
    def memory(incident_id: str) -> Any:
        inc = incident(incident_id)
        if inc.execution is None:
            return {"note": "the incident has no execution model"}
        from ..analyzers.memory import analyze_memory

        m = analyze_memory(inc.execution)
        return {
            **m.to_dict(),
            "stages": [s.__dict__ for s in m.stages],
            "heap_timeline": m.heap_timeline(),
            "findings": [dump(f) for f in inc.findings if f.category.value in ("memory", "data-skew")],
        }

    @app.get("/api/incidents/{incident_id}/graph", dependencies=[Depends(auth)])
    def graph(incident_id: str) -> Any:
        inc = incident(incident_id)
        if inc.execution is None:
            return {"stages": [], "propagation": []}
        from ..timeline.engine import failure_propagation_graph

        stages = [
            {
                "id": s.stage_id,
                "attempt": s.attempt,
                "name": s.name,
                "status": s.status,
                "parents": s.parent_ids,
                "jobs": s.job_ids,
            }
            for s in inc.execution.stages
        ]
        g = failure_propagation_graph(inc.execution)
        edges = [{"from": a, "to": b, "relation": d.get("relation")} for a, b, d in list(g.edges(data=True))[:3000]]
        jobs = [{"id": j.job_id, "result": j.result, "stages": j.stage_ids} for j in inc.execution.jobs]
        return {"stages": stages, "jobs": jobs, "propagation": edges}

    @app.get("/api/incidents/{incident_id}/comparison", dependencies=[Depends(auth)])
    def comparison(incident_id: str) -> Any:
        return {"comparisons": incident(incident_id).comparisons}

    @app.get("/api/kb/search", dependencies=[Depends(auth)])
    def kb_search(q: str, limit: int = 20) -> Any:
        kb = src.kb()
        if kb is None:
            return []
        with kb:
            return [r.to_dict() for r in kb.search(q, limit=limit)]

    @app.get("/api/kb/recurring", dependencies=[Depends(auth)])
    def kb_recurring() -> Any:
        kb = src.kb()
        if kb is None:
            return []
        with kb:
            return kb.recurring()

    @app.get("/api/kb/similar/{incident_id}", dependencies=[Depends(auth)])
    def kb_similar(incident_id: str) -> Any:
        inc = incident(incident_id)
        kb = src.kb()
        if kb is None:
            return []
        from ..signatures.engine import incident_signature

        with kb:
            return [
                r.to_dict()
                for r in kb.find_similar(
                    inc.failure_signature,
                    tokens=inc.signature_tokens or incident_signature(inc.hypotheses).tokens,
                    exclude=inc.id,
                )
            ]

    @app.get("/api/kb/history/{incident_id}", dependencies=[Depends(auth)])
    def kb_history(incident_id: str) -> Any:
        kb = src.kb()
        if kb is None:
            return {"annotations": [], "remediations": []}
        with kb:
            return {"annotations": kb.annotations(incident_id), "remediations": kb.remediations(incident_id)}

    @app.exception_handler(ConfigurationError)
    async def cfg_err(_: Request, exc: ConfigurationError) -> Any:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    return app


def run_dashboard(
    cfg: ForensicsConfig, *, kb_path: Path | None = None, incident_files: list[Path] | None = None
) -> None:  # pragma: no cover
    try:
        import uvicorn
    except ImportError as exc:
        raise OptionalDependencyError("The dashboard", "dashboard", "uvicorn") from exc
    from ..evidence.bundle import read_bundle

    incs = []
    for p in incident_files or []:
        incs.append(read_bundle(p, config=cfg).incident if p.suffix == ".sparkforensics" else Incident.load(p))
    app = create_app(cfg, kb_path=kb_path, incidents=incs)
    print(f"wisen-sparkforensics dashboard on http://{cfg.dashboard.host}:{cfg.dashboard.port}/")
    uvicorn.run(app, host=cfg.dashboard.host, port=cfg.dashboard.port, log_level="warning")
