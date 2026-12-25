"""Remediation and prevention guidance. Recommendations are advice; nothing is executed."""

from __future__ import annotations

from ..models.common import Complexity, HypothesisStatus, RiskLevel
from ..models.findings import Finding, Recommendation, RootCauseHypothesis
from ..rootcause.hypotheses import info
from ..rules.registry import RuleRegistry, default_registry
from ..utils.ids import short_hash

_PERMISSIONS = {
    "configuration": "Permission to change the application's Spark configuration (spark-submit or job definition).",
    "code": "Write access to the application code.",
    "dependency": "Permission to change the job's environment (image, packages, jars).",
    "infrastructure": "Cluster/platform administration (node pools, quotas, cluster manager settings).",
    "data": "Access to the input data and its producer.",
    "monitoring": "Access to the monitoring/alerting configuration.",
}
_ROLLBACK = {
    "configuration": "Restore the previous configuration values.",
    "code": "Revert the code change.",
    "dependency": "Pin the previous environment artifact.",
    "infrastructure": "Revert the platform change through its change process.",
    "data": "Restore the previous input or contract version.",
    "monitoring": "Remove the new alert.",
}

CHECKLISTS: dict[str, list[str]] = {
    "memory": [
        "Enable spark.eventLog.logStageExecutorMetrics=true to record per-stage peak memory.",
        "Enable spark.executor.processTreeMetrics.enabled=true to see process RSS (JVM, Python, other).",
        "Alert when peak heap exceeds 85% of spark.executor.memory.",
        "Size memoryOverhead from observed RSS, not from heap.",
    ],
    "executor": [
        "Collect executor logs and cluster-manager container status with every failed run.",
        "Enable spark.decommission.enabled where nodes are preemptible.",
        "Track unexpected executor removals per run as a reliability metric.",
    ],
    "shuffle": [
        "Keep shuffle data across executor loss (external shuffle service, shuffle tracking, decommission migration).",
        "Alert on FetchFailed task end reasons.",
    ],
    "data-quality": [
        "Validate inputs against a data contract before heavy processing.",
        "Record schema snapshots of inputs per run and alert on non-additive changes.",
        "Quarantine malformed records instead of failing the whole job when acceptable.",
    ],
    "dependency": [
        "Build one pinned environment (image or packed venv) used by driver and executors.",
        "Record environment fingerprints per run and diff them on failure.",
    ],
    "streaming": [
        "Alert on input rate > processing rate for several consecutive batches.",
        "Alert on state rows growing without bound and on a stuck watermark.",
        "Back up checkpoints before deploying query changes; never edit them in place.",
    ],
    "configuration": [
        "Keep job configuration in version control and diff it on failure.",
        "Review deprecated settings when upgrading Spark.",
    ],
    "default": [
        "Keep event logs (spark.eventLog.enabled=true) for every production run.",
        "Store investigation bundles in the incident knowledge base for recurrence detection.",
    ],
}


class RemediationEngine:
    def __init__(self, registry: RuleRegistry | None = None) -> None:
        self.registry = registry or default_registry()

    def recommend(
        self, hypotheses: list[RootCauseHypothesis], findings: list[Finding], *, max_items: int = 20
    ) -> list[Recommendation]:
        fmap = {f.id: f for f in findings}
        out: list[Recommendation] = []
        seen: set[str] = set()
        targets = [
            h
            for h in hypotheses
            if h.status
            in (
                HypothesisStatus.CONFIRMED,
                HypothesisStatus.PROBABLE,
                HypothesisStatus.POSSIBLE,
                HypothesisStatus.CONTRIBUTING,
            )
        ]
        for h in targets:
            for fid in h.supporting_findings:
                f = fmap.get(fid)
                if f is None or not f.remediation:
                    continue
                r = self.registry.get(f.rule_id)
                spec = r.spec if r else None
                kind = spec.remediation_kind if spec else "configuration"
                key = f"{f.rule_id}"
                if key in seen:
                    continue
                seen.add(key)
                rec = Recommendation(
                    id=f"REC-{short_hash(h.key, f.rule_id)}".upper(),
                    finding_ids=[f.id],
                    hypothesis_id=h.id,
                    kind=kind,
                    title=f"{spec.name if spec else f.title}",
                    proposal=f.remediation,
                    supporting_evidence_ids=f.evidence_ids[:10],
                    expected_effect=(
                        spec.expected_effect
                        if spec and spec.expected_effect
                        else f"Addresses: {info(h.key).title.lower()}."
                    ),
                    complexity=spec.complexity if spec else Complexity.MEDIUM,
                    risk=spec.risk if spec else RiskLevel.LOW,
                    required_permissions=(
                        spec.permissions if spec and spec.permissions else _PERMISSIONS.get(kind, "")
                    ),
                    environments=["all"],
                    verification=f.verification
                    or h.verification
                    or "Rerun and compare with this investigation (sparkforensics compare).",
                    rollback=_ROLLBACK.get(kind, ""),
                    prevention=(spec.prevention if spec and spec.prevention else info(h.key).prevention),
                    config_changes=dict(f.attributes.get("config_changes", {})),
                )
                out.append(rec)
                h.remediation.append(rec.id)
                if len(out) >= max_items:
                    return out
        return out

    @staticmethod
    def checklist(categories: list[str]) -> list[str]:
        items: list[str] = []
        for c in [*categories, "default"]:
            for i in CHECKLISTS.get(c, []):
                if i not in items:
                    items.append(i)
        return items
