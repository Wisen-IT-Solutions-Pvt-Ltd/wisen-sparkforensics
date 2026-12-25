# Knowledge base

A local SQLite file that keeps incidents, their signatures and what people learned about them.

```python
from wisen_sparkforensics import EventLogInvestigator, IncidentKnowledgeBase

with IncidentKnowledgeBase("incidents.db") as kb:
    incident = EventLogInvestigator(knowledge_base=kb).investigate("today.zst")
    print(incident.similar_incidents)            # earlier incidents with a similar signature
    kb.add(incident, tags=["nightly", "orders"])
    kb.annotate(incident.id, "raised spark.executor.memoryOverhead to 2g", author="sre")
    kb.record_remediation(incident.id, "spark.executor.memoryOverhead=2g", outcome="fixed")
    kb.set_resolution(incident.id, "resolved", confirmed_root_cause="Python workers outgrew the overhead")
    kb.search("memoryOverhead")                  # full-text (SQLite FTS5 when available)
    kb.recurring(min_count=3)                    # signatures seen at least three times
```

```bash
sparkforensics incidents add incident.json --kb incidents.db
sparkforensics incidents similar INC-86372A9F3D6A --kb incidents.db
sparkforensics incidents resolve INC-86372A9F3D6A --status resolved --root-cause "bad input file" --kb incidents.db
sparkforensics incidents export incidents.jsonl --kb incidents.db
```

## What is stored

For each incident:

- id, title, status, category and severity;
- the signature and its tokens;
- an executive summary and the top root cause;
- tags and prevention notes;
- the incident JSON without the execution model (pass `store_payload=False` to keep only the
  metadata).

Annotations and remediation records are stored in their own tables. Adding the same incident again
updates it, and keeps the fields people set: resolution, confirmed root cause and tags.

`confirmed_root_cause` is only ever set by a person. The tool's hypotheses stay hypotheses.

## Operations

- `apply_retention(max_age_days=180)` deletes old incidents and keeps unresolved ones by default.
- `backup(path)` makes an online SQLite backup.
- `export_jsonl` and `import_jsonl` move incidents between machines.
- The schema is versioned (`schema_version`) and migrated forward when the file is opened. A file
  from a newer version is refused rather than modified.
