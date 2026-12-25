"""Prometheus metrics and OpenTelemetry spans (``[observability]`` extra). Nothing is exported unless you call these.

Labels are deliberately low-cardinality: category, severity and status only. Application ids,
executor ids, hosts and signatures are never used as labels.
"""

from __future__ import annotations

from typing import Any

from ..exceptions import OptionalDependencyError
from ..models.incident import Incident


class PrometheusMetrics:
    def __init__(self, registry: Any = None, namespace: str = "sparkforensics") -> None:
        try:
            from prometheus_client import CollectorRegistry, Counter, Histogram
        except ImportError as exc:
            raise OptionalDependencyError("Prometheus metrics", "observability", "prometheus-client") from exc
        self.registry = registry or CollectorRegistry()
        self.incidents = Counter(
            f"{namespace}_incidents_total",
            "Investigations by outcome",
            ["category", "severity", "status"],
            registry=self.registry,
        )
        self.findings = Counter(
            f"{namespace}_findings_total", "Findings by category", ["category"], registry=self.registry
        )
        self.recurring = Counter(
            f"{namespace}_recurring_incidents_total",
            "Incidents matching earlier incidents",
            ["category"],
            registry=self.registry,
        )
        self.anomalies = Counter(
            f"{namespace}_anomalies_total", "Anomalies detected", ["metric"], registry=self.registry
        )
        self.evidence = Histogram(
            f"{namespace}_evidence_records",
            "Evidence records per investigation",
            buckets=(10, 50, 100, 500, 1000, 5000, 20000),
            registry=self.registry,
        )

    def observe(self, inc: Incident) -> None:
        c = inc.classification
        self.incidents.labels(c.primary, c.severity.value, inc.status.value).inc()
        for f in inc.findings:
            self.findings.labels(f.category.value).inc()
        if inc.similar_incidents:
            self.recurring.labels(c.primary).inc()
        for a in inc.anomalies:
            self.anomalies.labels(str(a.get("metric", "unknown"))[:40]).inc()
        self.evidence.observe(len(inc.evidence))

    def exposition(self) -> bytes:
        from prometheus_client import generate_latest

        return bytes(generate_latest(self.registry))


def otel_span(inc: Incident, tracer: Any = None) -> None:
    """Record a finished investigation as an OpenTelemetry span with summary attributes."""
    try:
        from opentelemetry import trace
    except ImportError as exc:
        raise OptionalDependencyError("OpenTelemetry export", "observability", "opentelemetry-api") from exc
    t = tracer or trace.get_tracer("wisen_sparkforensics")
    with t.start_as_current_span("sparkforensics.investigation") as span:
        top = inc.top_hypothesis
        span.set_attribute("sparkforensics.incident_id", inc.id)
        span.set_attribute("sparkforensics.status", inc.status.value)
        span.set_attribute("sparkforensics.category", inc.classification.primary)
        span.set_attribute("sparkforensics.severity", inc.classification.severity.value)
        span.set_attribute("sparkforensics.findings", len(inc.findings))
        span.set_attribute("sparkforensics.evidence", len(inc.evidence))
        if top:
            span.set_attribute("sparkforensics.top_hypothesis", top.key)
            span.set_attribute("sparkforensics.top_confidence", top.confidence)
