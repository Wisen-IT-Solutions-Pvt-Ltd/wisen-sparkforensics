# Dashboard

A local web view of the incidents in a knowledge base (`[dashboard]` extra).

```bash
sparkforensics dashboard --kb incidents.db           # http://127.0.0.1:8765
```

```python
from wisen_sparkforensics.dashboard.app import create_app

app = create_app(kb_path="incidents.db")     # a FastAPI app, for your own ASGI server
```

The dashboard lists incidents with filters and search. For each incident it shows the summary,
the hypotheses with their evidence, the timeline, the evidence table, the recommendations and
similar incidents. It serves only JSON and static files from the package. Responses carry a
strict Content Security Policy, `X-Frame-Options: DENY` and `nosniff`. Every value is rendered
as text, never as HTML.

## Binding and authentication

By default it binds to `127.0.0.1`. To bind to any other address you need both settings:

```yaml
dashboard:
  host: 0.0.0.0
  allow_remote: true
```

and a token of at least 16 characters, passed in the environment rather than a file:

```bash
export SPARKFORENSICS_DASHBOARD_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
sparkforensics --config dashboard.yaml dashboard --kb incidents.db
```

API requests then need `Authorization: Bearer <token>`. Put TLS in front of it with a reverse
proxy; the dashboard itself serves plain HTTP.
