# Evidence, bundles and reports

## Evidence

```python
for ev in incident.evidence[:5]:
    print(ev.id, ev.origin.value, ev.source_type.value, ev.source_location, ev.reliability.value)
incident.get_evidence("EV-9d401ad47c90bc08")
```

```bash
sparkforensics evidence list incident.json --search "OutOfMemory"
sparkforensics evidence verify incident.sparkforensics   # bundle file hashes and every record's hash
```

Derived evidence (an aggregate, a computed ratio, a correlated pair) is marked `derived` and lists
the records it was derived from. Evidence is deduplicated by id. Records beyond
`limits.max_evidence` (50,000 by default) are not stored, and the incident records how many were
left out.

## Bundles

A `.sparkforensics` bundle is a ZIP archive with a manifest, the incident JSON and SHA-256 hashes
for every part.

```python
path = incident.export_bundle("incident.sparkforensics")                  # redacted (strict) by default
path = incident.export_bundle("incident.sparkforensics", include_execution=False)   # smaller
```

```python
from wisen_sparkforensics.evidence import read_bundle, verify_bundle

bundle = verify_bundle("incident.sparkforensics")   # raises IntegrityError if anything was changed
bundle.incident
```

Opening a bundle checks:

- every member name (no absolute paths, `..` or symlinks);
- the member count and total size;
- each member's compression ratio, against compression bombs;
- every hash.

Nothing in a bundle is executed. JSON is the only format read. A valid hash shows that the content
has not changed since the bundle was written. It does not authenticate who wrote it.

## Reports

| Format | Call | Notes |
|---|---|---|
| Console | `incident.summary()`, `show_root_causes()`, `show_timeline()`, `show_evidence()`, `show_recommendations()` | Rich output; the methods also return plain text |
| HTML | `incident.export("incident.html")` | Self-contained, autoescaped, with a strict Content Security Policy and no external requests |
| Markdown | `incident.export("incident.md")` | For tickets and postmortems |
| JSON | `incident.export("incident.json")` / `incident.to_json()` | The full incident; `Incident.load(path)` reads it back |
| Text | `incident.export("incident.txt")` | |
| CSV | `write_evidence_csv(incident.evidence, "evidence.csv")` | Formula-injection safe |
| PDF | `incident.export("incident.pdf")` | Needs WeasyPrint; not tested |

`executive_summary(incident)` is a one-paragraph summary for people who will not read the rest.
`build_report(incident)` returns the report as a dictionary, for your own templates.
