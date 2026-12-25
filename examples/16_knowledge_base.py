"""Keep incidents in a local SQLite knowledge base: similar incidents, search, resolution, recurrence."""

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator, IncidentKnowledgeBase

(OUT / "incidents.db").unlink(missing_ok=True)
with IncidentKnowledgeBase(OUT / "incidents.db") as kb:
    for name in ("transient-retry", "divide-by-zero", "worker-crash"):
        kb.add(EventLogInvestigator().investigate(REAL / f"{name}.jsonl.gz"), tags=["nightly"])

    # Given a knowledge base, an investigation looks up earlier incidents with a similar failure
    # signature: here an earlier UDF failure (transient-retry) resembles today's (udf-failure).
    latest = EventLogInvestigator(knowledge_base=kb).investigate(REAL / "udf-failure.jsonl.gz")
    for match in latest.similar_incidents:
        print(f"similar: {match['id']}  score={match['score']:.2f}  {match['title'][:60]}")

    kb.add(latest)
    kb.set_resolution(latest.id, "resolved", confirmed_root_cause="bad input row reached the UDF")
    print("full-text search 'division':", [(r.id, r.title[:40]) for r in kb.search("division")])
    print("recurring signatures:", kb.recurring(min_count=2))
    print("stats:", kb.stats())
