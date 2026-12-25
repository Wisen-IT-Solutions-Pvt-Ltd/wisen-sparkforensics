"""Local incident knowledge base on SQLite (no server, no cloud).

Stores incident summaries, root-cause hypotheses, failure signatures (tokens, for similarity),
resolution status, confirmed root causes (set by people), remediation history and annotations.
Full-text search uses SQLite FTS5 when the SQLite build has it and falls back to LIKE otherwise.
Stored data is the already-redacted incident; raw logs are never stored.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..exceptions import KnowledgeBaseError
from ..models.incident import Incident
from ..signatures.engine import incident_signature, jaccard

SCHEMA_VERSION = 2

MIGRATIONS: dict[int, list[str]] = {
    1: [
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)",
        """CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY, investigation_id TEXT, created_at TEXT, updated_at TEXT, title TEXT,
            application_id TEXT, application_name TEXT, status TEXT, category TEXT, severity TEXT,
            signature TEXT, summary TEXT, root_cause TEXT, confirmed_root_cause TEXT,
            resolution_status TEXT DEFAULT 'open', tags TEXT DEFAULT '[]', payload TEXT)""",
        "CREATE INDEX IF NOT EXISTS ix_inc_sig ON incidents(signature)",
        "CREATE INDEX IF NOT EXISTS ix_inc_created ON incidents(created_at)",
        "CREATE TABLE IF NOT EXISTS signature_tokens (incident_id TEXT, token TEXT, PRIMARY KEY (incident_id, token))",
        "CREATE INDEX IF NOT EXISTS ix_tok ON signature_tokens(token)",
        """CREATE TABLE IF NOT EXISTS annotations (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, author TEXT,
            created_at TEXT, text TEXT)""",
    ],
    2: [
        """CREATE TABLE IF NOT EXISTS remediations (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, created_at TEXT,
            action TEXT, outcome TEXT, author TEXT)""",
        "ALTER TABLE incidents ADD COLUMN prevention TEXT DEFAULT ''",
    ],
}
_FTS = "CREATE VIRTUAL TABLE IF NOT EXISTS incidents_fts USING fts5(id UNINDEXED, title, summary, root_cause, tags, prevention)"
_COLUMNS = (
    "id",
    "investigation_id",
    "created_at",
    "updated_at",
    "title",
    "application_id",
    "application_name",
    "status",
    "category",
    "severity",
    "signature",
    "summary",
    "root_cause",
    "confirmed_root_cause",
    "resolution_status",
    "tags",
    "prevention",
)


@dataclass
class KBRecord:
    id: str
    title: str
    created_at: str
    status: str
    category: str
    severity: str
    signature: str | None
    summary: str
    root_cause: str
    confirmed_root_cause: str | None
    resolution_status: str
    application_id: str | None
    tags: list[str]
    score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class IncidentKnowledgeBase:
    def __init__(self, path: str | Path = "incidents.db") -> None:
        self.path = Path(path)
        try:
            self.conn = sqlite3.connect(self.path)
        except sqlite3.Error as exc:
            raise KnowledgeBaseError(f"cannot open knowledge base {self.path}: {exc}") from exc
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.fts = False
        self._migrate()

    # ------------------------------------------------------------------ schema
    def _migrate(self) -> None:
        cur = self.conn.cursor()
        cur.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
        row = cur.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        version = int(row[0]) if row else 0
        if version > SCHEMA_VERSION:
            raise KnowledgeBaseError(
                f"{self.path} has schema {version}, newer than this version supports ({SCHEMA_VERSION})"
            )
        for v in range(version + 1, SCHEMA_VERSION + 1):
            for stmt in MIGRATIONS[v]:
                try:
                    cur.execute(stmt)
                except sqlite3.OperationalError as exc:
                    if "duplicate column" not in str(exc):
                        raise KnowledgeBaseError(f"migration {v} failed: {exc}") from exc
            cur.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)", (str(v),))
        try:
            cur.execute(_FTS)
            self.fts = True
        except sqlite3.OperationalError:
            self.fts = False
        self.conn.commit()

    @property
    def schema_version(self) -> int:
        row = self.conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        return int(row[0]) if row else 0

    # ------------------------------------------------------------------ writing
    def add(self, incident: Incident, *, store_payload: bool = True, tags: list[str] | None = None) -> str:
        """Insert or update (deduplicated by incident id). Human-set fields are preserved on update."""
        top = incident.top_hypothesis
        sig = incident.failure_signature
        toks = incident.signature_tokens or incident_signature(incident.hypotheses).tokens
        now = datetime.now(timezone.utc).isoformat()
        existing = self.conn.execute(
            "SELECT confirmed_root_cause, resolution_status, tags FROM incidents WHERE id=?", (incident.id,)
        ).fetchone()
        all_tags = sorted(set(tags or []) | set(incident.tags) | set(json.loads(existing["tags"]) if existing else []))
        prevention = "; ".join(dict.fromkeys(r.prevention for r in incident.recommendations if r.prevention))[:2000]
        from ..reporting.report import executive_summary

        row = {
            "id": incident.id,
            "investigation_id": incident.investigation_id,
            "created_at": incident.created_at.isoformat(),
            "updated_at": now,
            "title": incident.title,
            "application_id": incident.application_id,
            "application_name": incident.application_name,
            "status": incident.status.value,
            "category": incident.classification.primary,
            "severity": incident.classification.severity.value,
            "signature": sig,
            "summary": executive_summary(incident)[:4000],
            "root_cause": f"{top.title} ({top.status.value}, {top.confidence:.2f})" if top else "inconclusive",
            "confirmed_root_cause": (existing["confirmed_root_cause"] if existing else None)
            or incident.confirmed_root_cause,
            "resolution_status": (existing["resolution_status"] if existing else None) or incident.resolution_status,
            "tags": json.dumps(all_tags),
            "prevention": prevention,
        }
        cols = ", ".join(_COLUMNS)
        qs = ", ".join("?" for _ in _COLUMNS)
        self.conn.execute(
            f"INSERT OR REPLACE INTO incidents ({cols}, payload) VALUES ({qs}, ?)",
            [row[c] for c in _COLUMNS]
            + [incident.to_json(indent=None, include_execution=False) if store_payload else None],
        )
        self.conn.execute("DELETE FROM signature_tokens WHERE incident_id=?", (incident.id,))
        self.conn.executemany("INSERT OR IGNORE INTO signature_tokens VALUES (?, ?)", [(incident.id, t) for t in toks])
        if self.fts:
            self.conn.execute("DELETE FROM incidents_fts WHERE id=?", (incident.id,))
            self.conn.execute(
                "INSERT INTO incidents_fts VALUES (?, ?, ?, ?, ?, ?)",
                (incident.id, row["title"], row["summary"], row["root_cause"], " ".join(all_tags), prevention),
            )
        self.conn.commit()
        return incident.id

    def annotate(self, incident_id: str, text: str, *, author: str = "") -> None:
        self._require(incident_id)
        self.conn.execute(
            "INSERT INTO annotations(incident_id, author, created_at, text) VALUES (?,?,?,?)",
            (incident_id, author, datetime.now(timezone.utc).isoformat(), text[:10000]),
        )
        self.conn.commit()

    def set_resolution(self, incident_id: str, status: str, *, confirmed_root_cause: str | None = None) -> None:
        if status not in ("open", "mitigated", "resolved", "wont-fix", "duplicate"):
            raise KnowledgeBaseError(f"invalid resolution status {status!r}")
        self._require(incident_id)
        self.conn.execute(
            "UPDATE incidents SET resolution_status=?, confirmed_root_cause=COALESCE(?, confirmed_root_cause), updated_at=? WHERE id=?",
            (status, confirmed_root_cause, datetime.now(timezone.utc).isoformat(), incident_id),
        )
        self.conn.commit()

    def record_remediation(self, incident_id: str, action: str, *, outcome: str = "", author: str = "") -> None:
        self._require(incident_id)
        self.conn.execute(
            "INSERT INTO remediations(incident_id, created_at, action, outcome, author) VALUES (?,?,?,?,?)",
            (incident_id, datetime.now(timezone.utc).isoformat(), action[:4000], outcome[:4000], author),
        )
        self.conn.commit()

    def _require(self, incident_id: str) -> None:
        if not self.conn.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone():
            raise KnowledgeBaseError(f"no incident {incident_id}")

    # ------------------------------------------------------------------ reading
    def _record(self, r: sqlite3.Row, score: float = 0.0) -> KBRecord:
        return KBRecord(
            r["id"],
            r["title"],
            r["created_at"],
            r["status"],
            r["category"],
            r["severity"],
            r["signature"],
            r["summary"],
            r["root_cause"],
            r["confirmed_root_cause"],
            r["resolution_status"],
            r["application_id"],
            json.loads(r["tags"] or "[]"),
            score,
        )

    def get(self, incident_id: str) -> KBRecord | None:
        r = self.conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return self._record(r) if r else None

    def load_incident(self, incident_id: str) -> Incident | None:
        r = self.conn.execute("SELECT payload FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return Incident.from_json(r["payload"]) if r and r["payload"] else None

    def list_incidents(
        self, *, limit: int = 50, category: str | None = None, status: str | None = None, resolution: str | None = None
    ) -> list[KBRecord]:
        where, args = [], []
        for col, val in (("category", category), ("status", status), ("resolution_status", resolution)):
            if val is not None:
                where.append(f"{col}=?")
                args.append(val)
        # column names come from the fixed tuple above; every value is bound
        cond = " WHERE " + " AND ".join(where) if where else ""
        sql = "SELECT * FROM incidents" + cond + " ORDER BY created_at DESC LIMIT ?"  # nosec B608
        return [self._record(r) for r in self.conn.execute(sql, [*args, int(limit)])]

    def search(self, query: str, *, limit: int = 20) -> list[KBRecord]:
        terms = [t for t in query.replace('"', " ").split() if t]
        if not terms:
            return []
        if self.fts:
            fts_q = " ".join(f'"{t}"' for t in terms)
            rows = self.conn.execute(
                "SELECT i.*, bm25(incidents_fts) AS rank FROM incidents_fts f JOIN incidents i ON i.id=f.id "
                "WHERE incidents_fts MATCH ? ORDER BY rank LIMIT ?",
                (fts_q, int(limit)),
            ).fetchall()
            return [self._record(r, score=round(-float(r["rank"]), 3)) for r in rows]
        clauses = " AND ".join("(title LIKE ? OR summary LIKE ? OR root_cause LIKE ? OR tags LIKE ?)" for _ in terms)
        args: list[str] = []
        for t in terms:
            args += [f"%{t}%"] * 4
        # the clauses are fixed LIKE templates; every search term is bound
        sql = f"SELECT * FROM incidents WHERE {clauses} ORDER BY created_at DESC LIMIT ?"  # nosec B608
        rows = self.conn.execute(sql, [*args, int(limit)]).fetchall()
        return [self._record(r, 1.0) for r in rows]

    def find_similar(
        self,
        signature: str | None,
        *,
        tokens: list[str] | None = None,
        limit: int = 10,
        min_score: float = 0.3,
        exclude: str | None = None,
    ) -> list[KBRecord]:
        out: dict[str, KBRecord] = {}
        if signature:
            for r in self.conn.execute("SELECT * FROM incidents WHERE signature=?", (signature,)):
                if r["id"] != exclude:
                    out[r["id"]] = self._record(r, 1.0)
        if tokens:
            qs = ",".join("?" for _ in tokens)
            # only "?" placeholders are interpolated; every token is bound
            sql = f"SELECT DISTINCT incident_id FROM signature_tokens WHERE token IN ({qs})"  # nosec B608
            cands = {row[0] for row in self.conn.execute(sql, tokens)}
            for cid in cands - set(out) - {exclude}:
                ctoks = [
                    row[0]
                    for row in self.conn.execute("SELECT token FROM signature_tokens WHERE incident_id=?", (cid,))
                ]
                score = jaccard(tokens, ctoks)
                if score >= min_score:
                    r = self.conn.execute("SELECT * FROM incidents WHERE id=?", (cid,)).fetchone()
                    if r:
                        out[cid] = self._record(r, round(score, 3))
        return sorted(out.values(), key=lambda m: -m.score)[:limit]

    def recurring(self, *, min_count: int = 2) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT signature, COUNT(*) n, MIN(created_at) first, MAX(created_at) last, MAX(title) title "
            "FROM incidents WHERE signature IS NOT NULL GROUP BY signature HAVING n >= ? ORDER BY n DESC",
            (min_count,),
        )
        return [dict(r) for r in rows]

    def annotations(self, incident_id: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.conn.execute(
                "SELECT author, created_at, text FROM annotations WHERE incident_id=? ORDER BY id", (incident_id,)
            )
        ]

    def remediations(self, incident_id: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.conn.execute(
                "SELECT created_at, action, outcome, author FROM remediations WHERE incident_id=? ORDER BY id",
                (incident_id,),
            )
        ]

    def stats(self) -> dict[str, Any]:
        n = self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        by_cat = dict(self.conn.execute("SELECT category, COUNT(*) FROM incidents GROUP BY category").fetchall())
        by_res = dict(
            self.conn.execute("SELECT resolution_status, COUNT(*) FROM incidents GROUP BY resolution_status").fetchall()
        )
        return {
            "incidents": n,
            "by_category": by_cat,
            "by_resolution": by_res,
            "schema_version": self.schema_version,
            "fts": self.fts,
        }

    # ------------------------------------------------------------------ maintenance
    def apply_retention(self, *, max_age_days: float, keep_unresolved: bool = True) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).isoformat()
        cond = "created_at < ?" + (
            " AND resolution_status IN ('resolved','wont-fix','duplicate')" if keep_unresolved else ""
        )
        # the condition is one of two fixed strings; the cutoff is bound
        sql = f"SELECT id FROM incidents WHERE {cond}"  # nosec B608
        ids = [r[0] for r in self.conn.execute(sql, (cutoff,))]
        for i in ids:
            self.delete(i, commit=False)
        self.conn.commit()
        return len(ids)

    def delete(self, incident_id: str, *, commit: bool = True) -> None:
        for table in ("signature_tokens", "annotations", "remediations"):  # fixed table names
            self.conn.execute(f"DELETE FROM {table} WHERE incident_id=?", (incident_id,))  # nosec B608
        if self.fts:
            self.conn.execute("DELETE FROM incidents_fts WHERE id=?", (incident_id,))
        self.conn.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
        if commit:
            self.conn.commit()

    def iter_export(self) -> Iterator[dict[str, Any]]:
        for r in self.conn.execute("SELECT * FROM incidents ORDER BY created_at"):
            d = {c: r[c] for c in _COLUMNS}
            d["tags"] = json.loads(d["tags"] or "[]")
            d["annotations"] = self.annotations(r["id"])
            d["remediations"] = self.remediations(r["id"])
            d["payload"] = json.loads(r["payload"]) if r["payload"] else None
            yield d

    def export_jsonl(self, path: str | Path) -> int:
        n = 0
        with Path(path).open("w", encoding="utf-8", newline="\n") as fh:
            for d in self.iter_export():
                fh.write(json.dumps({"kind": "wisen-sparkforensics/kb-record", **d}, default=str) + "\n")
                n += 1
        return n

    def import_jsonl(self, path: str | Path) -> int:
        n = 0
        with Path(path).open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                d = json.loads(line)
                if d.get("kind") != "wisen-sparkforensics/kb-record":
                    continue
                if d.get("payload"):
                    inc = Incident.model_validate(d["payload"])
                    inc.resolution_status = d.get("resolution_status") or inc.resolution_status
                    inc.confirmed_root_cause = d.get("confirmed_root_cause") or inc.confirmed_root_cause
                    self.add(inc, tags=d.get("tags") or [])
                    if d.get("resolution_status"):
                        self.conn.execute(
                            "UPDATE incidents SET resolution_status=?, confirmed_root_cause=? WHERE id=?",
                            (d["resolution_status"], d.get("confirmed_root_cause"), d["id"]),
                        )
                    for a in d.get("annotations") or []:
                        self.conn.execute(
                            "INSERT INTO annotations(incident_id, author, created_at, text) VALUES (?,?,?,?)",
                            (d["id"], a.get("author", ""), a.get("created_at"), a.get("text", "")),
                        )
                    self.conn.commit()
                    n += 1
        return n

    def backup(self, path: str | Path) -> Path:
        dest = sqlite3.connect(str(path))
        with dest:
            self.conn.backup(dest)
        dest.close()
        return Path(path)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> IncidentKnowledgeBase:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
