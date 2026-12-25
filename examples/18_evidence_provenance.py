"""Every finding cites evidence; every evidence record has provenance and an integrity hash."""

from _common import REAL
from wisen_sparkforensics import EventLogInvestigator

incident = EventLogInvestigator().investigate(REAL / "corrupt-parquet.jsonl.gz")
for finding in incident.findings[:3]:
    print(f"\n{finding.rule_id} [{finding.severity.value}, {finding.confidence:.2f}] {finding.summary}")
    for evidence_id in finding.evidence_ids[:2]:
        ev = incident.get_evidence(evidence_id)
        if ev is None:
            continue
        print(f"  {ev.id} {ev.origin.value} from {ev.source_type.value} ({ev.source_location})")
        print(f"    sha256={(ev.integrity_hash or '')[:16]}... reliability={ev.reliability.value}")
