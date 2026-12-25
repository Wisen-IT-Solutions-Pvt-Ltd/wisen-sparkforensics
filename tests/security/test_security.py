from __future__ import annotations

import ast
import json
import zipfile
from pathlib import Path

import pytest

from builders import EventLogBuilder, exception_failure, simple_app
from wisen_sparkforensics.evidence.bundle import read_bundle
from wisen_sparkforensics.exceptions import ConfigurationError, IntegrityError, UnsafeInputError
from wisen_sparkforensics.investigation import ForensicInvestigation
from wisen_sparkforensics.security import REDACTED, Redactor, redact_sql_literals
from wisen_sparkforensics.security.safe_io import SafeZipReader, check_member_name, safe_extract, safe_load_yaml_text

SRC = Path(__file__).resolve().parents[2] / "src" / "wisen_sparkforensics"


def zip_with(path: Path, members: dict[str, bytes], *, symlink: str | None = None) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, d in members.items():
            zf.writestr(n, d)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "/etc/passwd")
    return path


@pytest.mark.parametrize("name", ["../evil.txt", "/abs.txt", "a/../../b", "C:\\x.txt", "a\\b"])
def test_archive_member_names_rejected(name: str) -> None:
    with pytest.raises(UnsafeInputError):
        check_member_name(name)


def test_zip_slip_symlink_and_bomb(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputError):
        SafeZipReader(
            zip_with(tmp_path / "a.zip", {"../x": b"1"}), max_total_bytes=10**6, max_members=10, max_ratio=100
        )
    with pytest.raises(UnsafeInputError):
        SafeZipReader(
            zip_with(tmp_path / "b.zip", {"ok": b"1"}, symlink="link"),
            max_total_bytes=10**6,
            max_members=10,
            max_ratio=100,
        )
    with pytest.raises(UnsafeInputError):
        SafeZipReader(
            zip_with(tmp_path / "c.zip", {"zeros": b"\0" * 5_000_000}),
            max_total_bytes=10**9,
            max_members=10,
            max_ratio=100,
        )
    with pytest.raises(UnsafeInputError):
        SafeZipReader(
            zip_with(tmp_path / "d.zip", {f"f{i}": b"1" for i in range(20)}),
            max_total_bytes=10**6,
            max_members=5,
            max_ratio=100,
        )
    with pytest.raises(UnsafeInputError):
        SafeZipReader(
            zip_with(tmp_path / "e.zip", {"big": b"x" * 2000}), max_total_bytes=1000, max_members=5, max_ratio=10**6
        )
    ok = SafeZipReader(
        zip_with(tmp_path / "f.zip", {"a/b.txt": b"hello"}), max_total_bytes=10**6, max_members=10, max_ratio=100
    )
    out = safe_extract(ok, tmp_path / "out")
    assert out[0].read_bytes() == b"hello" and (tmp_path / "out") in out[0].parents


def test_bundle_with_traversal_member_rejected(tmp_path: Path) -> None:
    p = zip_with(
        tmp_path / "x.sparkforensics",
        {"manifest.json": b'{"schema": "wisen-sparkforensics/bundle"}', "../../owned": b"x"},
    )
    with pytest.raises(UnsafeInputError):
        read_bundle(p)
    with pytest.raises(IntegrityError):
        read_bundle(
            zip_with(
                tmp_path / "y.sparkforensics",
                {"manifest.json": b'{"schema": "wisen-sparkforensics/bundle", "files": []}'},
            )
        )


def test_yaml_safety() -> None:
    with pytest.raises(ConfigurationError):
        safe_load_yaml_text("!!python/object/apply:os.system ['echo pwned']")
    with pytest.raises(ConfigurationError):
        safe_load_yaml_text("a: 1\na: 2\n")
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}]\n" for p, c in zip("abcdefgh", "bcdefghi", strict=False)
    )
    bomb += "z: " + "[" + ", ".join(["*i"] * 120) + "]\n"
    with pytest.raises(UnsafeInputError):
        safe_load_yaml_text(bomb)


def test_redaction_patterns() -> None:
    r = Redactor()
    text = (
        "aws AKIAABCDEFGHIJKLMNOP key sk-ant-abcdefghijklmnopqrstuvwxyz "
        "jdbc:postgresql://db/x?user=a&password=s3cr3t url https://bob:pw@host/x mail bob@example.com "
        "card 4111 1111 1111 1111 ssn 123-45-6789 Bearer abcdefghijklmnop123 xoxb-1234567890-abc"
    )
    out = r.redact_text(text)
    for secret in (
        "AKIAABCDEFGHIJKLMNOP",
        "sk-ant-abcdef",
        "s3cr3t",
        "bob:pw",
        "bob@example.com",
        "4111 1111 1111 1111",
        "123-45-6789",
        "abcdefghijklmnop123",
        "xoxb-1234567890",
    ):
        assert secret not in out, secret
    assert "application_1798000000000_0001" in r.redact_text("application_1798000000000_0001")  # ids survive
    assert "local-1798105851433" in r.redact_text("local-1798105851433")
    assert r.redact_config({"spark.hadoop.fs.s3a.secret.key": "x", "spark.executor.memory": "4g"}) == {
        "spark.hadoop.fs.s3a.secret.key": REDACTED,
        "spark.executor.memory": "4g",
    }
    assert (
        redact_sql_literals("SELECT * FROM t WHERE email = 'a@b.c' AND id = 42 AND col1 > 3.5")
        == "SELECT * FROM t WHERE email = ? AND id = ? AND col1 > ?"
    )
    assert Redactor(enabled=False).redact_text("password=x") == "password=x"


def test_secrets_never_reach_evidence_reports_or_bundles(tmp_path: Path) -> None:
    b = EventLogBuilder(conf={"spark.hadoop.fs.s3a.secret.key": "TOPSECRETVALUE", "spark.jdbc.password": "hunter2"})
    b.executor("1").job(0, [0], at=1000).stage(0, at=2000)
    b.task(
        0,
        0,
        end=exception_failure(
            "java.sql.SQLException: auth failed for jdbc:mysql://db?password=hunter2 token=ghp_" + "a" * 36
        ),
    )
    b.stage_end(0, at=3000, failure="boom password=hunter2").job_end(
        0, at=3100, ok=False, message="password=hunter2"
    ).end()
    inc = ForensicInvestigation().add_model(b.model()).run()
    blob = inc.to_json()
    for p in ("html", "md", "json", "csv", "txt"):
        blob += inc.export(tmp_path / f"r.{p}").read_text(encoding="utf-8")
    with zipfile.ZipFile(inc.export_bundle(tmp_path / "b.sparkforensics")) as zf:
        for n in zf.namelist():
            blob += zf.read(n).decode("utf-8", errors="replace")
    assert "TOPSECRETVALUE" not in blob and "hunter2" not in blob and "ghp_aaaa" not in blob


def test_html_report_escapes_evidence(tmp_path: Path) -> None:
    b = simple_app(
        failure_text="java.lang.RuntimeException: <script>alert(1)</script><img src=x onerror=alert(2)>", ok=False
    )
    html = ForensicInvestigation().add_model(b.model()).run().export(tmp_path / "r.html").read_text(encoding="utf-8")
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html and "onerror=alert(2)>" not in html
    assert "default-src 'none'" in html


def test_source_never_executes_or_unpickles() -> None:
    banned_calls = {"eval", "exec", "compile"}
    for py in SRC.rglob("*.py"):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in banned_calls, f"{py}: {node.func.id}()"
            if isinstance(node, ast.Attribute) and node.attr in ("loads", "load") and isinstance(node.value, ast.Name):
                assert node.value.id not in ("pickle", "cPickle", "marshal", "dill", "cloudpickle"), (
                    f"{py}: {node.value.id}.{node.attr}"
                )
            if isinstance(node, ast.Import | ast.ImportFrom):
                mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                assert not any(m in ("pickle", "marshal", "dill", "cloudpickle", "subprocess") for m in mods), (
                    f"{py}: import {mods}"
                )


def test_no_network_or_telemetry_by_default() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in SRC.rglob("*.py"))
    assert "posthog" not in text and "segment.io" not in text and "sentry_sdk" not in text
    from wisen_sparkforensics.config import ForensicsConfig

    c = ForensicsConfig()
    assert not c.ai.enabled and not c.load_plugins and c.dashboard.host == "127.0.0.1"


def test_malicious_event_values_are_inert() -> None:
    b = simple_app()
    b.add(
        {
            "Event": "SparkListenerJobStart",
            "Job ID": 5,
            "Submission Time": "__import__('os').system('x')",
            "Stage IDs": "notalist",
            "Properties": {"spark.job.description": "{{7*7}} ${jndi:ldap://x}"},
        }
    )
    m = b.model()
    assert m.diagnostics.malformed_lines >= 1
    assert json.dumps(m.model_dump(mode="json"))


def test_committed_fixtures_contain_no_machine_details() -> None:
    """Fixtures recorded on a developer machine must go through tests/fixtures/sanitize.py first."""
    import importlib.util

    from conftest import FIXTURES

    spec = importlib.util.spec_from_file_location("fixture_sanitize", FIXTURES / "sanitize.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.scan() == {}
    s = mod.Sanitizer(roots={"C:\\Users\\alice": "/home/sparkuser"}, users=["alice"], hosts=["build-box"])
    out = s.text("file:///C:/Users/alice/tmp/x at build-box:4040 by alice from 192.168.1.20; derby-10.16.1.1.jar")
    assert out == "file:///home/sparkuser/tmp/x at driver-host:4040 by sparkuser from 10.0.0.1; derby-10.16.1.1.jar"
