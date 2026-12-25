from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FIXTURES
from typer.testing import CliRunner

from builders import OOM_TRACE, simple_app
from wisen_sparkforensics.cli import app

runner = CliRunner()
REAL = FIXTURES / "eventlogs" / "4.0.5"
SYN = FIXTURES / "synthetic"


def run(*args: str, code: int = 0) -> str:
    r = runner.invoke(app, list(args))
    assert r.exit_code == code, (r.exit_code, r.output, r.exception)
    return r.output


@pytest.fixture()
def oom_log(tmp_path: Path) -> Path:
    return simple_app(failure_text=OOM_TRACE, ok=False).write(tmp_path / "oom.json")


@pytest.fixture()
def incident_json(tmp_path: Path, oom_log: Path) -> Path:
    out = tmp_path / "incident.json"
    run("investigate", "eventlog", str(oom_log), "--out", str(out))
    return out


def test_version_doctor_modes() -> None:
    assert "0.1.0" in run("version")
    d = json.loads(run("--json", "doctor"))
    assert d["rules"] >= 150
    assert "offline" in json.loads(run("--json", "modes"))


def test_investigate_eventlog_outputs(tmp_path: Path, oom_log: Path) -> None:
    data = json.loads(run("--json", "investigate", "eventlog", str(oom_log)))
    assert data["hypotheses"][0]["key"] == "executor-heap-oom"
    run("-q", "investigate", "eventlog", str(oom_log), "--out", str(tmp_path / "r.html"))
    assert "<html" in (tmp_path / "r.html").read_text(encoding="utf-8")
    run("investigate", "eventlog", str(oom_log), "--fail-on", "high", code=10)
    y = run("--output", "yaml", "investigate", "eventlog", str(oom_log))
    assert "investigation_id:" in y


def test_investigate_with_sources_and_kb(tmp_path: Path) -> None:
    d = SYN / "heartbeat-gc"
    kb = tmp_path / "kb.db"
    out = run(
        "--json",
        "investigate",
        "eventlog",
        str(d / "eventlog.jsonl"),
        "--log",
        str(d / "driver.log"),
        "--gc-log",
        str(d / "executor-3-gc.log"),
        "--kb",
        str(kb),
    )
    data = json.loads(out)
    assert data["hypotheses"][0]["key"] in ("gc-pressure", "executor-heartbeat-timeout")
    listed = json.loads(run("--json", "incidents", "list", "--kb", str(kb)))
    assert listed and listed[0]["id"] == data["id"]
    assert json.loads(run("--json", "incidents", "search", "customer", "--kb", str(kb)))
    run("incidents", "resolve", data["id"], "--status", "resolved", "--root-cause", "GC", "--kb", str(kb))
    run("incidents", "annotate", data["id"], "note", "--kb", str(kb))
    run("incidents", "similar", data["id"], "--kb", str(kb))
    run("incidents", "recurring", "--kb", str(kb))
    run("incidents", "export", str(tmp_path / "kb.jsonl"), "--kb", str(kb))
    run("incidents", "import", str(tmp_path / "kb.jsonl"), "--kb", str(tmp_path / "kb2.db"))
    run("incidents", "backup", str(tmp_path / "b.db"), "--kb", str(kb))
    run("incidents", "retention", "--max-age-days", "10000", "--kb", str(kb))


def test_platform_and_policy(tmp_path: Path) -> None:
    d = SYN / "preemption"
    pol = tmp_path / "p.yaml"
    pol.write_text("version: 1\nsuppress: [EXEC015]\n")
    data = json.loads(
        run(
            "--json",
            "investigate",
            "eventlog",
            str(d / "eventlog.jsonl"),
            "--platform",
            str(d / "k8s-events.json"),
            "--policy",
            str(pol),
        )
    )
    assert data["hypotheses"][0]["key"] == "executor-preemption"
    assert any(t["rule_id"] == "EXEC015" and t["status"] == "suppressed" for t in data["rule_trace"])


def test_focused_investigations(tmp_path: Path) -> None:
    d = SYN / "container-memory-kill"
    ex = json.loads(
        run("--json", "investigate", "executor", "--executor-id", "2", "--event-log", str(d / "eventlog.jsonl"))
    )
    assert ex["data"]["removal_kind"] == "container-memory-kill"
    st = json.loads(run("--json", "investigate", "stage", "--stage-id", "1", "--event-log", str(d / "eventlog.jsonl")))
    assert len(st["data"]["attempts"]) == 2
    tk = json.loads(run("--json", "investigate", "task", "--task-id", "100", "--event-log", str(d / "eventlog.jsonl")))
    assert tk["data"]["task"]["reason"] == "FetchFailed"
    run("investigate", "executor", "--executor-id", "99", "--event-log", str(d / "eventlog.jsonl"), code=3)
    run("investigate", "executor", "--executor-id", "1", code=2)
    sm = json.loads(run("--json", "investigate", "streaming", str(SYN / "streaming-lag" / "progress.jsonl")))
    assert sm["data"]["queries"][0]["behind_fraction"] == 1.0


def test_analyze_commands(tmp_path: Path) -> None:
    st = tmp_path / "st.txt"
    st.write_text(OOM_TRACE)
    assert json.loads(run("--json", "analyze", "exception", str(st)))["kinds"][0]["kind"] == "jvm-heap-oom"
    gc = SYN / "heartbeat-gc" / "executor-3-gc.log"
    assert json.loads(run("--json", "analyze", "gc", str(gc)))["full_gcs"] == 6
    assert "memory" in json.loads(run("--json", "analyze", "memory", str(REAL / "udf-failure.jsonl.gz")))["data"]
    sh = json.loads(run("--json", "analyze", "shuffle", str(SYN / "container-memory-kill" / "eventlog.jsonl")))
    assert sh["after_executor_loss"] == 1
    assert json.loads(run("--json", "signatures", "match", str(st)))["matches"][0]["id"] == "SIG-OOM-HEAP"
    assert len(json.loads(run("--json", "signatures", "list"))) >= 20


def test_timeline_compare_correlate(tmp_path: Path) -> None:
    run("timeline", str(REAL / "udf-failure.jsonl.gz"), "--out", str(tmp_path / "t.csv"))
    assert (tmp_path / "t.csv").read_text().startswith("time,")
    c = json.loads(
        run("--json", "compare", str(REAL / "healthy-baseline.jsonl.gz"), str(REAL / "healthy-drift.jsonl.gz"))
    )
    assert any(x["name"] == "spark.sql.shuffle.partitions" for x in c["changes"])
    corr = json.loads(run("--json", "correlate", "--sources", str(SYN / "heartbeat-gc")))
    assert corr["relationships"]


def test_rules_commands() -> None:
    rows = json.loads(run("--json", "rules", "list", "--group", "memory"))
    assert all("memory" in r["id"].lower() or r for r in rows) and len(rows) >= 10
    assert json.loads(run("--json", "rules", "describe", "mem001"))["id"] == "MEM001"
    run("rules", "describe", "NOPE999", code=2)
    kinds = json.loads(run("--json", "rules", "kinds"))
    assert any(k["id"] == "jvm-heap-oom" for k in kinds) and len(kinds) > 50
    sigs = json.loads(run("--json", "rules", "kinds", "--signals"))
    assert {"connection", "no-heartbeat"} <= {s["id"] for s in sigs}
    assert "failure kinds" in run("rules", "kinds")


def test_evidence_bundle_report(tmp_path: Path, incident_json: Path) -> None:
    ev = json.loads(run("--json", "evidence", "list", str(incident_json), "--search", "heap"))
    assert ev
    b = tmp_path / "x.sparkforensics"
    run("bundle", "export", str(incident_json), "--out", str(b))
    assert json.loads(run("--json", "bundle", "inspect", str(b)))["valid"]
    run("evidence", "verify", str(b))
    run("report", "generate", str(b), "--format", "md", "--out", str(tmp_path / "r.md"))
    assert (tmp_path / "r.md").read_text(encoding="utf-8").startswith("# ")
    bad = tmp_path / "bad.sparkforensics"
    bad.write_bytes(b"not a zip")
    run("evidence", "verify", str(bad), code=3)
    md = tmp_path / "from-ext.md"
    run("report", "generate", str(incident_json), "--out", str(md))
    assert md.read_text(encoding="utf-8").lstrip().startswith("#")


def test_ai_disabled_and_offline(tmp_path: Path, incident_json: Path) -> None:
    run("ai", "ask", str(incident_json), "--send", code=6)
    cfg = tmp_path / "c.yaml"
    cfg.write_text("ai:\n  enabled: true\n  provider: offline\n")
    run("--config", str(cfg), "ai", "ask", str(incident_json), code=6)  # still needs --send
    note = json.loads(
        run("--json", "--config", str(cfg), "ai", "ask", str(incident_json), "--send", "--task", "postmortem")
    )
    assert note["disclaimer"].startswith("AI-generated") and note["provider"] == "offline-template"


def test_bad_inputs() -> None:
    run("investigate", "eventlog", "missing.json", code=2)
    run("--output", "xml", "version", code=2)
