"""Rule registry: the built-in catalog plus rules from policies and plugins."""

from __future__ import annotations

from collections.abc import Iterable

from ..exceptions import RuleError
from .base import Rule, collect_rules
from .catalog import (
    config,
    dataquality,
    dependency,
    driver,
    evidence,
    executor,
    gc,
    infra,
    memory,
    network_storage,
    performance,
    serialization,
    shuffle,
    skew,
    sql,
    stage_task,
    streaming,
    trace,
)

CATALOG_MODULES = (
    memory,
    executor,
    infra,
    driver,
    stage_task,
    gc,
    shuffle,
    skew,
    dataquality,
    serialization,
    dependency,
    streaming,
    sql,
    config,
    network_storage,
    performance,
    evidence,
    trace,
)


class RuleRegistry:
    def __init__(self, rules: Iterable[Rule] = ()) -> None:
        self._rules: dict[str, Rule] = {}
        for r in rules:
            self.add(r)

    def add(self, rule: Rule, *, replace: bool = False) -> None:
        if rule.id in self._rules and not replace:
            raise RuleError(f"duplicate rule id {rule.id} ({rule.origin} vs {self._rules[rule.id].origin})")
        self._rules[rule.id] = rule

    def get(self, rule_id: str) -> Rule | None:
        return self._rules.get(rule_id.upper())

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(sorted(self._rules.values(), key=lambda r: r.id))

    def __len__(self) -> int:
        return len(self._rules)

    def ids(self) -> list[str]:
        return sorted(self._rules)

    def by_group(self, group: str) -> list[Rule]:
        return [r for r in self if group in r.spec.groups]


def builtin_rules() -> list[Rule]:
    return collect_rules(*CATALOG_MODULES)


def default_registry() -> RuleRegistry:
    return RuleRegistry(builtin_rules())
