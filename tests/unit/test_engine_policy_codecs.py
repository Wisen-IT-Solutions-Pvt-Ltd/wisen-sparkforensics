"""Rule-engine gating, declarative policy rules and event-log codec error paths."""

from __future__ import annotations

import gzip
import io
import struct
from collections.abc import Iterator
from typing import Any

import pytest

from builders import OOM_TRACE, make_context, make_inputs, simple_app
from wisen_sparkforensics.eventlogs import codecs
from wisen_sparkforensics.exceptions import ConfigurationError, EventLogError, RuleError
from wisen_sparkforensics.models.common import Category, Severity
from wisen_sparkforensics.models.findings import Finding
from wisen_sparkforensics.rules import RuleEngine, policy_from_dict, rule
from wisen_sparkforensics.rules.context import RuleContext
from wisen_sparkforensics.rules.policy import Policy


def _rule(rid: str, *, fire: bool = True, boom: bool = False, **kw: Any) -> Any:
    @rule(
        rid,
        f"rule {rid}",
        category=Category.UNKNOWN,
        severity=Severity.MEDIUM,
        confidence=0.6,
        description="test rule",
        requires=kw.pop("requires", ["events"]),
        hypothesis=f"h-{rid.lower()}",
        **kw,
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        if boom:
            raise RuntimeError("rule bug")
        if fire:
            yield ctx.finding("application", f"{rid} fired", evidence=[ctx.ev("app")])

    return check


def _run(rules: list[Any], policy: Policy | None = None, env: str | None = None, **model_kw: Any) -> dict[str, Any]:
    b = simple_app(**model_kw)
    ctx = make_context(make_inputs(b))
    findings, traces = RuleEngine(rules, policy, environment=env).run(ctx)
    return {"findings": findings, "trace": {t.rule_id: t for t in traces}}


# ---------------------------------------------------------------------- engine gating
def test_dependencies_environments_errors_and_missing_inputs() -> None:
    rules = [
        _rule("TST001"),
        _rule("TST002", fire=False),
        _rule("TST003", depends_on=["TST001"]),
        _rule("TST004", depends_on=["TST009"]),
        _rule("TST005", environments=["prod"]),
        _rule("TST006", boom=True),
        _rule("TST007", depends_on=["TST006"]),
        _rule("TST008", requires=["gc"]),
    ]
    out = _run(rules, env="dev")
    st = {k: v.status for k, v in out["trace"].items()}
    assert st == {
        "TST001": "fired",
        "TST002": "passed",
        "TST003": "fired",
        "TST004": "skipped",
        "TST005": "skipped",
        "TST006": "error",
        "TST007": "skipped",
        "TST008": "skipped",
    }
    assert "rule bug" in out["trace"]["TST006"].reason and "gc" in out["trace"]["TST008"].reason
    assert "prod" in out["trace"]["TST005"].reason
    assert _run([_rule("TST005", environments=["prod"])], env="prod")["trace"]["TST005"].status == "fired"


def test_spark_version_gate_skips_only_when_version_is_known_and_lower() -> None:
    r = _rule("TST010", min_spark=(9, 0), spark_versions=">=9.0")
    out = _run([r])
    assert out["trace"]["TST010"].status == "skipped" and ">=9.0" in out["trace"]["TST010"].reason
    ok = _run([_rule("TST011", min_spark=(3, 4))])
    assert ok["trace"]["TST011"].status == "fired"


def test_policy_severity_override_group_suppression_and_dedupe() -> None:
    pol = policy_from_dict({"severity": {"TST020": "critical"}, "suppress_groups": ["noisy"]})
    out = _run([_rule("TST020"), _rule("TST021", groups=["noisy"])], pol)
    assert out["trace"]["TST021"].status == "suppressed"
    f = next(x for x in out["findings"] if x.rule_id == "TST020")
    assert f.severity is Severity.CRITICAL and f.attributes["rule_origin"]
    # the same finding id produced twice keeps the higher-confidence copy
    from wisen_sparkforensics.rules.engine import _dedupe

    lo, hi = f.model_copy(update={"confidence": 0.1}), f.model_copy(update={"confidence": 0.9})
    assert [x.confidence for x in _dedupe([lo, hi])] == [0.9]


def test_rule_spec_rejects_unknown_inputs() -> None:
    with pytest.raises(RuleError, match="unknown inputs"):
        _rule("TST030", requires=["tea-leaves"])


# ---------------------------------------------------------------------- declarative policy rules
def _decl(when: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"rules": [{"id": "ORG100", "name": "Custom", "category": "storage", "when": when, **extra}]}


def test_declarative_rule_conditions_fire_and_stay_quiet() -> None:
    def fired(when: dict[str, Any], **model_kw: Any) -> bool:
        pol = policy_from_dict(_decl(when))
        b = simple_app(**model_kw)
        inp = make_inputs(
            b,
            logs={"driver.log": "26/12/23 04:00:00 ERROR TransportClient: Failed to connect to host/10.0.0.1:7337"},
            platform=[{"kind": "node-lost", "time": "2026-12-23T04:00:01Z", "message": "node gone"}],
        )
        _, traces = RuleEngine([], pol).run(make_context(inp))
        return next(t for t in traces if t.rule_id == "ORG100").status == "fired"

    oom = {"failure_text": OOM_TRACE, "ok": False}
    assert fired({"exception_kind": ["jvm-heap-oom"]}, **oom)
    assert not fired({"exception_kind": ["kryo-buffer-overflow"]}, **oom)
    assert fired({"message": "heap space"}, **oom) and not fired({"message": "no such text"}, **oom)
    assert fired({"config_missing": ["spark.acme.unset"]}) and not fired({"config_missing": ["spark.master"]})
    assert fired({"config_equals": {"spark.master": "local[4]"}}) is fired(
        {"config_equals": {"spark.master": "local[4]"}}
    )
    assert not fired({"config_equals": {"spark.master": "yarn-cluster-of-dreams"}})
    assert fired({"min_failed_tasks": 1}, **oom) and not fired({"min_failed_tasks": 1000}, **oom)
    assert fired({"app_failed": True}, **oom) and not fired({"app_failed": True})
    assert fired({"log_signal": ["connection"]}) and not fired({"log_signal": ["no-heartbeat"]})
    assert fired({"platform_kind": ["node-lost"]}) and not fired({"platform_kind": ["preempted"]})


@pytest.mark.parametrize(
    ("doc", "match"),
    [
        ([1, 2], "must be a mapping"),
        ({"version": 2}, "unsupported policy version"),
        ({"params": {"MEM001": 5}}, "must be a mapping"),
        ({"rules": ["not-a-mapping"]}, "a rule must be a mapping"),
        ({"rules": [{"id": "X", "when": {}}]}, "non-empty 'when'"),
        ({"rules": [{"id": "X", "when": {"message": "a"}, "severity": "apocalyptic"}]}, "invalid rule definition"),
        ({"rules": [{"when": {"message": "a"}}]}, "invalid rule definition"),
        ({"rules": [{"id": "X", "when": {"exception_kind": ["executor-heap-oom"]}}]}, "unknown failure kinds"),
        ({"rules": [{"id": "X", "when": {"log_signal": "no-such-signal"}}]}, "unknown log signals"),
    ],
)
def test_policy_rejections(doc: Any, match: str) -> None:
    with pytest.raises(ConfigurationError, match=match):
        policy_from_dict(doc)


def test_policy_merge_and_unknown_category_falls_back() -> None:
    a = policy_from_dict({"suppress": ["A1"], "params": {"R": {"x": 1}}})
    b = policy_from_dict(_decl({"message": "x"}, category="not-a-category") | {"params": {"R": {"y": 2}}})
    a.merge(b)
    assert a.params["R"] == {"x": 1, "y": 2} and a.rules[0].spec.category is Category.UNKNOWN
    assert len(a.sources) == 2


# ---------------------------------------------------------------------- codecs
def _iter(fn: Any, data: bytes) -> bytes:
    return b"".join(fn(io.BytesIO(data)))


def test_gzip_concatenated_members_truncation_and_corruption() -> None:
    data = gzip.compress(b"a\n" * 10) + gzip.compress(b"b\n" * 10)
    assert _iter(codecs.iter_gzip, data) == b"a\n" * 10 + b"b\n" * 10
    truncated = gzip.compress(bytes(range(256)) * 200)[:-200]
    assert len(_iter(codecs.iter_gzip, truncated)) > 0
    with pytest.raises(EventLogError, match="corrupt gzip"):
        _iter(codecs.iter_gzip, b"\x1f\x8b\x08\x00" + b"\xff" * 64)


def test_lz4_block_stream_framing_errors() -> None:
    pytest.importorskip("cramjam")
    payload = b"spark event log line\n" * 500
    enc = codecs.encode_lz4_block_stream(payload, block_size=1024)
    assert _iter(codecs.iter_lz4_block_stream, enc + enc) == payload * 2
    assert _iter(codecs.iter_lz4_block_stream, enc[:-30]) != b""  # in-progress log: decodable prefix
    assert _iter(codecs.iter_lz4_block_stream, enc[:10]) == b""
    with pytest.raises(EventLogError, match="missing LZ4Block magic"):
        _iter(codecs.iter_lz4_block_stream, b"X" * codecs.LZ4_HEADER)
    bad_len = codecs.LZ4_MAGIC + bytes([codecs.LZ4_METHOD_LZ4]) + struct.pack("<iii", -1, 10, 0)
    with pytest.raises(EventLogError, match="corrupt lz4 block header"):
        _iter(codecs.iter_lz4_block_stream, bad_len)
    bad_method = codecs.LZ4_MAGIC + bytes([0x70]) + struct.pack("<iii", 1, 1, 0) + b"x"
    with pytest.raises(EventLogError, match="unsupported lz4 block method"):
        _iter(codecs.iter_lz4_block_stream, bad_method)


def test_snappy_stream_framing_errors() -> None:
    pytest.importorskip("cramjam")
    payload = b"0123456789abcdef" * 4000
    enc = codecs.encode_snappy_stream(payload, block_size=4096)
    assert _iter(codecs.iter_snappy_stream, enc) == payload
    assert _iter(codecs.iter_snappy_stream, enc + enc) == payload * 2  # concatenated stream header skipped
    assert _iter(codecs.iter_snappy_stream, enc[:-5]) != b""
    with pytest.raises(EventLogError, match="missing SNAPPY magic"):
        _iter(codecs.iter_snappy_stream, b"NOTSNAPPY" * 2)
    with pytest.raises(EventLogError, match="corrupt snappy chunk length"):
        _iter(codecs.iter_snappy_stream, enc[:16] + struct.pack(">i", -5))


def test_zstd_truncation_corruption_and_unknown_codec() -> None:
    import zstandard

    payload = b"zstd line\n" * 3000
    enc = zstandard.ZstdCompressor().compress(payload)
    assert _iter(codecs.iter_zstd, enc) == payload
    with pytest.raises(EventLogError):
        _iter(codecs.iter_zstd, b"\x28\xb5\x2f\xfd" + b"\x00\xff" * 40)
    with pytest.raises(EventLogError, match="not supported"):
        _iter(codecs.decoder("brotli"), b"")
    assert codecs.decoder(None) is codecs.iter_plain


# ---------------------------------------------------------------------- dependency conflicts and signatures
def test_jar_conflicts_ignore_platform_classifiers_and_the_spark_distribution() -> None:
    from builders import EventLogBuilder
    from wisen_sparkforensics.analyzers import analyze_dependencies

    dist = "/opt/spark/jars"
    b = EventLogBuilder()
    env = next(e for e in b.events if e["Event"] == "SparkListenerEnvironmentUpdate")
    env["Classpath Entries"] = [
        [f"{dist}/spark-core_2.13-4.0.5.jar", "System Classpath"],
        [f"{dist}/jline-2.14.6.jar", "System Classpath"],
        [f"{dist}/jline-3.27.1-jdk8.jar", "System Classpath"],
        [f"{dist}/hive-shims-0.23-2.3.10.jar", "System Classpath"],
        [f"{dist}/hive-shims-2.3.10.jar", "System Classpath"],
        [f"{dist}/netty-transport-native-epoll-4.1.118.Final-linux-x86_64.jar", "System Classpath"],
        [f"{dist}/netty-transport-native-epoll-4.1.118.Final-linux-aarch_64.jar", "System Classpath"],
        [f"{dist}/jackson-databind-2.18.2.jar", "System Classpath"],
        ["spark://driver:7078/jars/jackson-databind-2.15.2.jar", "Added By User"],
    ]
    model = b.end().model()
    assert model.environment.classpath_origins["jackson-databind-2.15.2.jar"] == "user"
    assert model.environment.classpath_origins["jline-2.14.6.jar"] == "spark-distribution"
    deps = analyze_dependencies(model)
    assert [c.artifact for c in deps.jar_conflicts] == ["jackson-databind"]
    assert deps.bundled_multi_version == ["jline"]


def test_signature_ignores_contributing_factors_and_healthy_runs_have_none() -> None:
    from wisen_sparkforensics import ForensicInvestigation
    from wisen_sparkforensics.models.common import HypothesisStatus
    from wisen_sparkforensics.models.findings import RootCauseHypothesis
    from wisen_sparkforensics.signatures import incident_signature

    def h(key: str, status: HypothesisStatus) -> RootCauseHypothesis:
        return RootCauseHypothesis(
            id=f"H-{key}", key=key, title=key, description="", category=Category.MEMORY, status=status, confidence=0.7
        )

    cause = incident_signature([h("executor-heap-oom", HypothesisStatus.PROBABLE)])
    with_factor = incident_signature(
        [h("executor-heap-oom", HypothesisStatus.PROBABLE), h("jar-conflict", HypothesisStatus.CONTRIBUTING)]
    )
    assert cause.signature == with_factor.signature and cause.tokens == ["h:executor-heap-oom"]
    assert incident_signature([h("jar-conflict", HypothesisStatus.CONTRIBUTING)]).signature is None
    healthy = ForensicInvestigation().add_model(simple_app().model()).run()
    assert healthy.failure_signature is None and healthy.signature_tokens == []


def test_plugin_registry_typed_helpers() -> None:
    from wisen_sparkforensics.exception_intelligence.catalog import FailureKind
    from wisen_sparkforensics.exceptions import PluginError
    from wisen_sparkforensics.plugins import PluginRegistry
    from wisen_sparkforensics.signatures import SignatureDefinition

    reg = PluginRegistry()
    reg.add_failure_kind(FailureKind("acme-x", "ACME", Category.INFRASTRUCTURE, Severity.LOW, message="acme"))
    reg.add_signature(SignatureDefinition(id="acme-sig", title="ACME", kinds=["acme-x"]))
    assert reg.failure_kinds[0].id == "acme-x" and reg.signatures[0].id == "acme-sig"
    with pytest.raises(PluginError):
        reg.add_failure_kind("acme-x")  # type: ignore[arg-type]
    with pytest.raises(PluginError):
        reg.add_signature({"id": "x"})  # type: ignore[arg-type]


def test_plugin_ai_provider_is_used_by_name_and_markdown_labels_notes() -> None:
    from wisen_sparkforensics import ForensicInvestigation
    from wisen_sparkforensics.config import AISettings
    from wisen_sparkforensics.exceptions import ConfigurationError
    from wisen_sparkforensics.providers.assistant import OfflineProvider, build_provider
    from wisen_sparkforensics.reporting import to_markdown

    made: list[AISettings] = []

    def factory(settings: AISettings) -> OfflineProvider:
        made.append(settings)
        return OfflineProvider()

    settings = AISettings(enabled=True, provider="acme-gateway")
    assert isinstance(build_provider(settings, {"acme-gateway": factory}), OfflineProvider) and made
    with pytest.raises(ConfigurationError, match="plugin"):
        build_provider(settings)
    from wisen_sparkforensics import ForensicsConfig
    from wisen_sparkforensics.providers.assistant import InvestigationAssistant

    cfg = ForensicsConfig()
    cfg.ai.enabled, cfg.ai.provider = True, "offline"
    inc = ForensicInvestigation().add_model(simple_app(failure_text=OOM_TRACE, ok=False).model()).run()
    InvestigationAssistant(cfg).ask(inc, "explain-exception", authorized=True)
    md = to_markdown(inc)
    assert "## AI assistant notes (not evidence)" in md and inc.ai_notes[0].disclaimer in md
