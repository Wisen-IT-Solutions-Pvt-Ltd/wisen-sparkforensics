"""Write your own diagnostic rule in Python and run it next to the built-in catalog."""

from _common import REAL
from wisen_sparkforensics import ForensicInvestigation, default_registry, rule
from wisen_sparkforensics.models.common import Category, Severity


@rule(
    "ORG001",
    "Few shuffle partitions for the shuffle volume",
    category=Category.CONFIGURATION,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="Flags applications that shuffle more than 100 MiB per shuffle partition.",
    requires=["events", "environment"],
    hypothesis="org-few-shuffle-partitions",
    remediation="Raise spark.sql.shuffle.partitions or enable AQE partition coalescing.",
)
def few_partitions(ctx):  # type: ignore[no-untyped-def]
    parts = int(ctx.conf("spark.sql.shuffle.partitions") or 200)
    shuffled = sum(s.shuffle_write_bytes for s in ctx.model.stages)
    per_partition = shuffled / parts
    if per_partition > 100 * 2**20:
        yield ctx.finding(
            "application", f"{per_partition / 2**20:.0f} MiB shuffled per partition", evidence=[ctx.ev("env")]
        )


registry = default_registry()
registry.add(few_partitions)
incident = ForensicInvestigation(registry=registry).add_event_log(REAL / "skew.jsonl.gz").run()
trace = {t.rule_id: t for t in incident.rule_trace}
print("ORG001:", trace["ORG001"].status, f"in {trace['ORG001'].duration_ms} ms")
