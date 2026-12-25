# Alerts and observability

Nothing is sent anywhere unless you configure a sender.

## Notifications

```python
from wisen_sparkforensics.models.common import Severity
from wisen_sparkforensics.observability import NotificationPolicy, Notifier, slack_sender

notifier = Notifier(
    slack_sender(os.environ["SLACK_WEBHOOK_URL"]),
    policy=NotificationPolicy(min_severity=Severity.HIGH, max_per_hour=5, suppress_windows=[(1, 6)]),
)
notifier.notify(incident)          # True when sent; notifier.decide(incident) says why not
```

| Sender | Notes |
|---|---|
| `webhook_sender(url)` | JSON POST; HTTPS only |
| `slack_sender(url)`, `teams_sender(url)` | Incoming-webhook message formats |
| `email_sender(host=..., sender=..., recipients=[...], username=..., password_env="SMTP_PASSWORD")` | SMTP with STARTTLS; the password is read from the named environment variable |

The policy deduplicates by failure signature within a window, caps messages per hour and has
quiet hours. Below `min_severity` nothing is sent. The payload carries:

- incident id and title;
- severity and category;
- the top hypothesis with its status and confidence;
- impact.

It never carries raw evidence, log lines or configuration values. Delivery failures raise
`NotificationError`; they do not change the investigation.

## Prometheus

```python
from wisen_sparkforensics.observability import PrometheusMetrics

metrics = PrometheusMetrics()
metrics.observe(incident)
metrics.exposition()        # text format, for a /metrics endpoint or a push gateway
```

The metrics are:

- `sparkforensics_incidents_total` by category, severity and status;
- `sparkforensics_findings_total` by category;
- `sparkforensics_recurring_incidents_total` by category;
- `sparkforensics_anomalies_total` by metric;
- `sparkforensics_evidence_records`, a histogram of evidence records per investigation.

Labels are low-cardinality by design: no application ids, incident ids or host names. The
`[observability]` extra provides `prometheus-client`.

## OpenTelemetry

`otel_span(incident, tracer=None)` records an investigation as a span, with the same
low-cardinality attributes, through the OpenTelemetry tracer you pass or the globally
configured one.
