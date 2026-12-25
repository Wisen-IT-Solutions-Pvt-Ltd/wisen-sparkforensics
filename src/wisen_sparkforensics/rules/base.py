"""Diagnostic rule definitions.

A rule is declarative metadata (:class:`RuleSpec`) plus a check function that receives a
:class:`~wisen_sparkforensics.rules.context.RuleContext` and yields findings. The :func:`rule`
decorator returns a :class:`Rule`; nothing is registered globally, registries collect rules
explicitly so tests and policies see exactly the rules they load.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from ..exceptions import RuleError
from ..models.common import Category, Complexity, FindingRole, RiskLevel, Severity

if TYPE_CHECKING:
    from ..models.findings import Finding
    from .context import RuleContext

#: Evidence a rule can require. Rules whose required evidence is absent are skipped and
#: reported as "not evaluated", never as "passed".
INPUTS = frozenset(
    {
        "events",  # an event log, REST snapshot or live snapshot (application structure)
        "tasks",  # task-level metrics and end reasons
        "executors",  # executor lifecycle (added/removed)
        "environment",  # Spark configuration
        "sql",  # SQL executions
        "streaming",  # streaming queries (progress or termination)
        "exceptions",  # at least one exception from any source
        "logs",  # driver/executor/application logs
        "gc",  # GC logs
        "platform",  # Kubernetes/YARN/cloud events
        "baseline",  # a baseline run for comparison
        "history",  # several earlier runs (anomaly baselines)
        "env-snapshot",  # Python environment snapshots
        "profile",  # data profiles / contract results
        "trace",  # DataFrame transformation trace
    }
)
_ID = re.compile(r"^[A-Z]{2,6}\d{3}$")


@dataclass(frozen=True)
class RuleSpec:
    id: str
    name: str
    category: Category
    severity: Severity
    confidence: float
    description: str
    hypothesis: str | None
    remediation: str
    verification: str
    requires: frozenset[str]
    optional: frozenset[str] = frozenset()
    role: FindingRole = FindingRole.CAUSE
    contradicts: tuple[str, ...] = ()  # hypotheses this rule's findings argue against
    contradiction: str = ""  # human description of evidence that would argue against the finding
    confidence_note: str = ""  # how the confidence is computed
    prevention: str = ""
    expected_effect: str = ""
    remediation_kind: str = "configuration"
    complexity: Complexity = Complexity.LOW
    risk: RiskLevel = RiskLevel.LOW
    permissions: str = ""
    spark_versions: str = ">=3.4"
    min_spark: tuple[int, int] | None = None
    doc_refs: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    priority: int = 100
    depends_on: tuple[str, ...] = ()
    environments: tuple[str, ...] = ()  # empty = all environments
    params: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    version: str = "1"

    def __post_init__(self) -> None:
        if not _ID.match(self.id):
            raise RuleError(f"rule id {self.id!r} must look like MEM001 (2-6 capitals and 3 digits)")
        unknown = set(self.requires | self.optional) - INPUTS
        if unknown:
            raise RuleError(f"rule {self.id} uses unknown inputs {sorted(unknown)}; valid: {sorted(INPUTS)}")
        if not 0.0 <= self.confidence <= 1.0:
            raise RuleError(f"rule {self.id} confidence must be within [0, 1]")
        if not self.requires:
            raise RuleError(f"rule {self.id} must require at least one input")
        if self.role in (FindingRole.CAUSE, FindingRole.CONTRIBUTING, FindingRole.SYMPTOM) and not self.hypothesis:
            raise RuleError(f"rule {self.id} must name the hypothesis its findings support")

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "confidence_note": self.confidence_note,
            "role": self.role.value,
            "hypothesis": self.hypothesis,
            "contradicts": list(self.contradicts),
            "description": self.description,
            "requires": sorted(self.requires),
            "optional": sorted(self.optional),
            "contradiction": self.contradiction,
            "remediation": self.remediation,
            "verification": self.verification,
            "prevention": self.prevention,
            "expected_effect": self.expected_effect,
            "remediation_kind": self.remediation_kind,
            "complexity": self.complexity.value,
            "risk": self.risk.value,
            "permissions": self.permissions,
            "spark_versions": self.spark_versions,
            "doc_refs": list(self.doc_refs),
            "groups": list(self.groups),
            "priority": self.priority,
            "depends_on": list(self.depends_on),
            "environments": list(self.environments),
            "params": dict(self.params),
        }


CheckFn = Callable[["RuleContext"], Iterable["Finding"]]


@dataclass(frozen=True)
class Rule:
    spec: RuleSpec
    check: CheckFn
    origin: str = "builtin"

    @property
    def id(self) -> str:
        return self.spec.id

    def __repr__(self) -> str:
        return f"Rule({self.spec.id}: {self.spec.name})"


def rule(
    id: str,
    name: str,
    *,
    category: Category,
    severity: Severity,
    confidence: float,
    description: str,
    requires: Iterable[str],
    hypothesis: str | None = None,
    remediation: str = "",
    verification: str = "",
    **kwargs: Any,
) -> Callable[[CheckFn], Rule]:
    """Decorator turning a check function into a :class:`Rule`."""
    params = kwargs.pop("params", None)
    for key in ("optional", "contradicts", "doc_refs", "groups", "depends_on", "environments"):
        if key in kwargs:
            kwargs[key] = frozenset(kwargs[key]) if key == "optional" else tuple(kwargs[key])
    spec = RuleSpec(
        id=id,
        name=name,
        category=category,
        severity=severity,
        confidence=confidence,
        description=" ".join(description.split()),
        hypothesis=hypothesis,
        remediation=" ".join(remediation.split()),
        verification=" ".join(verification.split()),
        requires=frozenset(requires),
        params=MappingProxyType(dict(params or {})),
        **kwargs,
    )

    def wrap(fn: CheckFn) -> Rule:
        return Rule(spec=spec, check=fn)

    return wrap


def collect_rules(*modules: Any) -> list[Rule]:
    out: list[Rule] = []
    for module in modules:
        for value in vars(module).values():
            if isinstance(value, Rule):
                out.append(value)
    return out
