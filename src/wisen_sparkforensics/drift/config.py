"""Configuration snapshots and drift: what changed, where, and how relevant it could be.

Values are compared after redaction, so secrets never appear in drift reports (a changed
secret shows as "redacted -> redacted" and is reported as changed only when the redacted
values differ, which they do not: secret rotation is invisible by design).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

#: Settings that differ on every run and say nothing about behaviour.
VOLATILE = re.compile(
    r"^(spark\.app\.(id|name|startTime|submitTime|attempt\.id)|spark\.driver\.(host|port|bindAddress|appUIAddress)|"
    r"spark\.executor\.id|spark\.ui\.proxyBase|spark\.blockManager\.port|spark\.kubernetes\.driver\.pod\.name|"
    r"spark\.kubernetes\.executor\.podNamePrefix|spark\.yarn\.app\.(id|container\.log\.dir)|spark\.org\.apache\.hadoop\.yarn\.server\..*|"
    r"spark\.repl\.class\.(uri|outputDir)|spark\.sql\.warehouse\.dir|spark\.files|spark\.jars|spark\.submit\.pyFiles|"
    r"spark\.history\..*|spark\.eventLog\.dir|spark\.ui\.filters|spark\.app\.initial\..*)$"
)

_AREAS: list[tuple[str, str, str]] = [
    # (prefix, area, relevance)
    ("spark.executor.memory", "memory", "high"),
    ("spark.executor.pyspark.memory", "memory", "high"),
    ("spark.driver.memory", "memory", "high"),
    ("spark.driver.maxResultSize", "driver", "high"),
    ("spark.memory.", "memory", "high"),
    ("spark.executor.cores", "resources", "high"),
    ("spark.executor.instances", "resources", "high"),
    ("spark.dynamicAllocation.", "resources", "high"),
    ("spark.shuffle.", "shuffle", "high"),
    ("spark.reducer.", "shuffle", "high"),
    ("spark.sql.shuffle.partitions", "shuffle", "high"),
    ("spark.sql.adaptive.", "sql", "high"),
    ("spark.sql.ansi.enabled", "sql", "high"),
    ("spark.sql.autoBroadcastJoinThreshold", "sql", "high"),
    ("spark.sql.broadcastTimeout", "sql", "high"),
    ("spark.serializer", "serialization", "high"),
    ("spark.kryo", "serialization", "high"),
    ("spark.network.timeout", "network", "high"),
    ("spark.executor.heartbeatInterval", "network", "high"),
    ("spark.rpc.", "network", "medium"),
    ("spark.task.", "scheduling", "high"),
    ("spark.speculation", "scheduling", "medium"),
    ("spark.excludeOnFailure", "scheduling", "medium"),
    ("spark.sql.streaming.", "streaming", "high"),
    ("spark.sql.files.", "io", "medium"),
    ("spark.sql.parquet.", "io", "medium"),
    ("spark.sql.execution.arrow.", "python", "high"),
    ("spark.python.", "python", "medium"),
    ("spark.pyspark.", "python", "high"),
    ("spark.kubernetes.", "platform", "medium"),
    ("spark.yarn.", "platform", "medium"),
    ("spark.master", "platform", "high"),
    ("spark.submit.deployMode", "platform", "high"),
    ("spark.decommission.", "executor", "medium"),
    ("spark.storage.", "storage", "medium"),
    ("spark.local.dir", "storage", "medium"),
    ("spark.hadoop.", "io", "medium"),
    ("spark.sql.", "sql", "medium"),
    ("spark.ui.", "ui", "low"),
    ("spark.eventLog.", "observability", "low"),
    ("spark.metrics.", "observability", "low"),
]


def classify_key(key: str) -> tuple[str, str]:
    for prefix, area, rel in _AREAS:
        if key == prefix or key.startswith(prefix):
            return area, rel
    return "other", "low"


@dataclass
class ConfigChange:
    key: str
    before: str | None
    after: str | None
    area: str
    relevance: str


@dataclass
class ConfigDrift:
    changed: list[ConfigChange] = field(default_factory=list)
    added: dict[str, str] = field(default_factory=dict)
    removed: dict[str, str] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not (self.changed or self.added or self.removed)

    def by_area(self) -> dict[str, list[ConfigChange]]:
        out: dict[str, list[ConfigChange]] = {}
        for c in self.changed:
            out.setdefault(c.area, []).append(c)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed": [c.__dict__ for c in self.changed],
            "added": self.added,
            "removed": self.removed,
        }


def snapshot(props: dict[str, str]) -> dict[str, str]:
    """Configuration without volatile per-run keys."""
    return {k: v for k, v in sorted(props.items()) if not VOLATILE.match(k)}


def compare_configs(
    baseline: dict[str, str], current: dict[str, str], *, keys_only: set[str] | None = None
) -> ConfigDrift:
    a, b = snapshot(baseline), snapshot(current)
    drift = ConfigDrift()
    for k in sorted(set(a) | set(b)):
        if keys_only is not None and k not in keys_only and k not in b:
            continue
        va, vb = a.get(k), b.get(k)
        if va == vb:
            continue
        if va is None:
            drift.added[k] = vb or ""
        elif vb is None:
            drift.removed[k] = va
        else:
            area, rel = classify_key(k)
            drift.changed.append(ConfigChange(k, va, vb, area, rel))
    for k, v in drift.added.items():
        area, rel = classify_key(k)
        drift.changed.append(ConfigChange(k, None, v, area, rel))
    order = {"high": 0, "medium": 1, "low": 2}
    drift.changed.sort(key=lambda c: (order[c.relevance], c.key))
    return drift


#: (deprecated key, replacement, version it was deprecated in)
DEPRECATED: tuple[tuple[str, str, str], ...] = (
    ("spark.yarn.executor.memoryOverhead", "spark.executor.memoryOverhead", "2.3"),
    ("spark.yarn.driver.memoryOverhead", "spark.driver.memoryOverhead", "2.3"),
    ("spark.blacklist.enabled", "spark.excludeOnFailure.enabled", "3.1"),
    (
        "spark.blacklist.task.maxTaskAttemptsPerExecutor",
        "spark.excludeOnFailure.task.maxTaskAttemptsPerExecutor",
        "3.1",
    ),
    (
        "spark.blacklist.stage.maxFailedTasksPerExecutor",
        "spark.excludeOnFailure.stage.maxFailedTasksPerExecutor",
        "3.1",
    ),
    ("spark.blacklist.killBlacklistedExecutors", "spark.excludeOnFailure.killExcludedExecutors", "3.1"),
    ("spark.blacklist.timeout", "spark.excludeOnFailure.timeout", "3.1"),
    ("spark.storage.memoryFraction", "spark.memory.fraction (unified memory)", "1.6"),
    ("spark.shuffle.memoryFraction", "spark.memory.fraction (unified memory)", "1.6"),
    ("spark.storage.unrollFraction", "spark.memory.fraction (unified memory)", "1.6"),
    ("spark.memory.useLegacyMode", "unified memory management (option removed in 3.0)", "3.0"),
    ("spark.sql.execution.arrow.enabled", "spark.sql.execution.arrow.pyspark.enabled", "3.0"),
    ("spark.sql.execution.arrow.fallback.enabled", "spark.sql.execution.arrow.pyspark.fallback.enabled", "3.0"),
    (
        "spark.kubernetes.memoryOverheadFactor",
        "spark.executor.memoryOverheadFactor / spark.driver.memoryOverheadFactor",
        "3.3",
    ),
    ("spark.executor.port", "(removed; executors use spark.blockManager.port)", "2.0"),
    ("spark.yarn.am.port", "(no replacement; ephemeral)", "3.0"),
    ("spark.sql.legacy.timeParserPolicy", "fix the patterns (legacy policies are transitional)", "3.0"),
    ("spark.sql.hive.verifyPartitionPath", "spark.files.ignoreMissingFiles", "3.0"),
    ("spark.scheduler.listenerbus.eventqueue.size", "spark.scheduler.listenerbus.eventqueue.capacity", "2.3"),
)


def _ver(v: str | None) -> tuple[int, int]:
    m = re.match(r"(\d+)\.(\d+)", v or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def deprecated_in(props: dict[str, str], spark_version: str | None) -> list[dict[str, str]]:
    sv = _ver(spark_version) if spark_version else (99, 0)
    out = []
    for key, repl, since in DEPRECATED:
        if key in props and sv >= _ver(since):
            out.append({"key": key, "replacement": repl, "deprecated_since": since, "value": props[key]})
    return out
