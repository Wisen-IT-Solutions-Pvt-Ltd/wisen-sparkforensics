"""Match an incident against the failure signature catalog (built-in and your own YAML)."""

from _common import OUT, REAL
from wisen_sparkforensics import EventLogInvestigator
from wisen_sparkforensics.signatures import SignatureCatalog

incident = EventLogInvestigator().investigate(REAL / "module-missing.jsonl.gz")
print("incident signature:", incident.failure_signature)
for match in incident.signature_matches[:3]:
    print(f"  {match['score']:.2f}  {match['title']}")

custom = OUT / "team-signatures.yaml"
custom.write_text(
    "signatures:\n"
    "  - id: team-missing-wheel\n"
    "    title: Job wheel not shipped to executors\n"
    "    category: dependency\n"
    "    kinds: [python-module-missing]\n"
    "    resolution: Add the wheel with --py-files or spark.archives.\n",
    encoding="utf-8",
)
catalog = SignatureCatalog()
print("loaded", catalog.load_yaml(custom), "custom signature(s)")
for m in catalog.match_text("ModuleNotFoundError: No module named 'acme_utils'")[:2]:
    print(f"  {m['score']:.2f}  {m['id']}: {m['title']}")
