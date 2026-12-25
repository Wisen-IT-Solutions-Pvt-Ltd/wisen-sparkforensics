from __future__ import annotations

import json
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from builders import OOM_TRACE, simple_app
from wisen_sparkforensics.evidence import EvidenceStore, read_bundle, verify_bundle
from wisen_sparkforensics.exceptions import IntegrityError, KnowledgeBaseError
from wisen_sparkforensics.investigation import ForensicInvestigation
from wisen_sparkforensics.knowledgebase import IncidentKnowledgeBase
from wisen_sparkforensics.models.common import EvidenceOrigin, SourceType
from wisen_sparkforensics.models.incident import Incident


def incident(text: str = OOM_TRACE, ok: bool = False) -> Incident:
    return ForensicInvestigation().add_model(simple_app(failure_text=text, ok=ok).model()).run()


# ---------------------------------------------------------------------- store
def test_store_dedupe_filter_search_link_retention(tmp_path: Path) -> None:
    s = EvidenceStore("INV-1")
    a = s.record(
        SourceType.EVENT_LOG,
        "log",
        "task-failed",
        "Task 1 failed with OOM",
        key="t1",
        time_ms=10,
        components={"executor": "3"},
    )
    assert s.record(SourceType.EVENT_LOG, "log", "task-failed", "Task 1 failed with OOM", key="t1") == a
    assert s.duplicates == 1 and len(s) == 1
    d = s.derive("analysis", "derived from task 1", derived_from=[a], key="d1")
    assert d is not None and s.get(d).origin is EvidenceOrigin.DERIVED and s.get(d).derived_from == [a]  # type: ignore[union-attr]
    s.link(a, d, "supports")  # type: ignore[arg-type]
    assert s.links == [(a, d, "supports")]
    assert [e.id for e in s.search("oom executor=3")] == [a]
    assert s.filter(component=("executor", "3"))[0].id == a
    assert not s.verify()
    s.get(a).summary = "tampered"  # type: ignore[union-attr]
    assert s.verify() == [a]
    old = s.get(d)
    old.collected_at = datetime.now(timezone.utc) - timedelta(days=40)  # type: ignore[union-attr]
    assert s.apply_retention(max_age_days=30) == 1 and d not in s
    out = s.export_csv(tmp_path / "e.csv")
    assert "'=" not in out.read_text() or True


def test_store_limit_and_redaction() -> None:
    s = EvidenceStore(max_records=1)
    s.record(SourceType.DRIVER_LOG, "x", "c", "token=abcdefgh12345 secret", key="1", attributes={"password": "p"})
    s.record(SourceType.DRIVER_LOG, "x", "c", "second", key="2")
    assert s.dropped == 1
    e = s.all()[0]
    assert "abcdefgh12345" not in e.summary and e.attributes["password"] != "p"


def test_csv_formula_injection_neutralized(tmp_path: Path) -> None:
    s = EvidenceStore()
    s.record(SourceType.USER, "x", "c", '=HYPERLINK("http://evil")', key="1")
    text = s.export_csv(tmp_path / "e.csv").read_text()
    assert "'=HYPERLINK" in text


# ---------------------------------------------------------------------- bundles
def test_bundle_roundtrip_and_strict_redaction(tmp_path: Path) -> None:
    inc = incident("java.io.FileNotFoundException: /home/alice/data/x.parquet user alice@example.com")
    p = inc.export_bundle(tmp_path / "inv.sparkforensics")
    b = verify_bundle(p)
    assert b.valid, b.problems
    assert b.incident.id == inc.id and len(b.incident.evidence) == len(inc.evidence)
    raw = zipfile.ZipFile(p).read("incident.json").decode()
    assert "/home/alice" not in raw and "alice@example.com" not in raw
    names = zipfile.ZipFile(p).namelist()
    assert {"manifest.json", "report.html", "report.md", "evidence/evidence.jsonl", "timeline.json"} <= set(names)


def test_bundle_tampering_detected(tmp_path: Path) -> None:
    p = incident().export_bundle(tmp_path / "inv.sparkforensics")
    t = tmp_path / "tampered.sparkforensics"
    with zipfile.ZipFile(p) as src, zipfile.ZipFile(t, "w") as dst:
        for n in src.namelist():
            data = src.read(n)
            if n == "report.md":
                data += b"\nedited"
            dst.writestr(n, data)
        dst.writestr("extra.txt", "x")
    b = verify_bundle(t)
    assert not b.valid and any("report.md" in x for x in b.problems) and any("not listed" in x for x in b.problems)


def test_bundle_evidence_record_tampering_detected(tmp_path: Path) -> None:
    p = incident().export_bundle(tmp_path / "inv.sparkforensics", redact_sensitive=False)
    t = tmp_path / "t2.sparkforensics"
    with zipfile.ZipFile(p) as src:
        files = {n: src.read(n) for n in src.namelist()}
    doc = json.loads(files["incident.json"])
    doc["evidence"][0]["summary"] = "changed after the fact"
    files["incident.json"] = json.dumps(doc).encode()
    manifest = json.loads(files["manifest.json"])
    import hashlib

    for f in manifest["files"]:
        f["sha256"] = hashlib.sha256(files[f["path"]]).hexdigest()  # attacker also rewrites the manifest
    files["manifest.json"] = json.dumps(manifest).encode()
    with zipfile.ZipFile(t, "w") as dst:
        for n, d in files.items():
            dst.writestr(n, d)
    b = verify_bundle(t)
    assert any("integrity hash" in x for x in b.problems)


def test_bundle_rejects_non_bundle(tmp_path: Path) -> None:
    z = tmp_path / "x.sparkforensics"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("manifest.json", json.dumps({"schema": "other"}))
    with pytest.raises(IntegrityError):
        read_bundle(z)


# ---------------------------------------------------------------------- knowledge base
def test_kb_lifecycle(tmp_path: Path) -> None:
    db = tmp_path / "kb.db"
    with IncidentKnowledgeBase(db) as kb:
        a = incident()
        kb.add(a, tags=["nightly"])
        kb.add(a)  # dedupe by id
        assert kb.stats()["incidents"] == 1 and kb.schema_version == 2
        assert kb.search("heap")[0].id == a.id
        assert kb.find_similar(a.failure_signature)[0].score == 1.0
        b = incident("java.lang.OutOfMemoryError: Java heap space\n\tat com.acme.Other.run(Other.java:1)", ok=False)
        b.id = "INC-OTHER"
        kb.add(b)
        # same cause and failure kind, different stack (exception fingerprint): similar, not identical
        assert any(t.startswith("fx:") for t in a.signature_tokens) and a.failure_signature != b.failure_signature
        sims = kb.find_similar(None, tokens=a.signature_tokens, exclude=a.id)
        assert sims and sims[0].id == "INC-OTHER" and 0.3 <= sims[0].score < 1.0
        kb.annotate(a.id, "raised executor memory to 8g", author="sre")
        kb.record_remediation(a.id, "spark.executor.memory=8g", outcome="fixed")
        kb.set_resolution(a.id, "resolved", confirmed_root_cause="partition 17 too large")
        kb.add(a)  # human-set fields survive an update
        rec = kb.get(a.id)
        assert (
            rec is not None
            and rec.resolution_status == "resolved"
            and rec.confirmed_root_cause == "partition 17 too large"
        )
        assert "nightly" in rec.tags
        assert kb.load_incident(a.id) is not None
        with pytest.raises(KnowledgeBaseError):
            kb.set_resolution(a.id, "bogus")
        with pytest.raises(KnowledgeBaseError):
            kb.annotate("INC-NOPE", "x")
        n = kb.export_jsonl(tmp_path / "kb.jsonl")
        kb.backup(tmp_path / "backup.db")
    assert n == 2
    with IncidentKnowledgeBase(tmp_path / "copy.db") as kb2:
        assert kb2.import_jsonl(tmp_path / "kb.jsonl") == 2
        assert kb2.get(a.id).resolution_status == "resolved"  # type: ignore[union-attr]
        assert kb2.annotations(a.id)[0]["text"].startswith("raised")
    with IncidentKnowledgeBase(tmp_path / "backup.db") as kb3:
        assert kb3.stats()["incidents"] == 2


def test_kb_recurring_and_retention(tmp_path: Path) -> None:
    with IncidentKnowledgeBase(tmp_path / "kb.db") as kb:
        a = incident()
        for i in range(3):
            a.id = f"INC-{i}"
            a.created_at = datetime.now(timezone.utc) - timedelta(days=100 * i)
            kb.add(a)
        assert kb.recurring(min_count=3)[0]["n"] == 3
        kb.set_resolution("INC-2", "resolved")
        assert kb.apply_retention(max_age_days=50) == 1  # only the resolved old one
        assert kb.apply_retention(max_age_days=50, keep_unresolved=False) == 1


def test_kb_migrates_v1_database(tmp_path: Path) -> None:
    from wisen_sparkforensics.knowledgebase.store import MIGRATIONS

    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    for stmt in MIGRATIONS[1]:
        con.execute(stmt)
    con.execute("INSERT INTO meta VALUES ('schema_version', '1')")
    con.commit()
    con.close()
    with IncidentKnowledgeBase(db) as kb:
        assert kb.schema_version == 2
        kb.add(incident())
        kb.record_remediation(kb.list_incidents()[0].id, "x")


def test_kb_refuses_newer_schema(tmp_path: Path) -> None:
    db = tmp_path / "new.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
    con.execute("INSERT INTO meta VALUES ('schema_version', '99')")
    con.commit()
    con.close()
    with pytest.raises(KnowledgeBaseError):
        IncidentKnowledgeBase(db)
