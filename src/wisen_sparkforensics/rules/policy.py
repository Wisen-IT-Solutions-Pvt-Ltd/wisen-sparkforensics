"""YAML diagnostic policies: suppression, severity overrides, parameters, groups, environments
and declarative custom rules (no code is executed from a policy).

.. code-block:: yaml

    version: 1
    suppress: [PERF004]
    suppress_groups: [performance]
    severity: {SHF005: low}
    params: {SKEW001: {ratio: 6}}
    environments:
      prod: {suppress: [CFG013]}
    rules:
      - id: ORG001
        name: Landing file missing
        category: storage
        severity: high
        hypothesis: org-landing-file-missing
        description: The daily landing file was not delivered.
        when:
          exception_kind: [file-not-found]
          message: "landing/\\d{8}"
        remediation: Check the upstream delivery job.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..exceptions import ConfigurationError
from ..models.common import Category, FindingRole, Severity
from ..models.findings import Finding
from ..security.safe_io import safe_load_yaml
from .base import Rule, RuleSpec
from .context import RuleContext

_ALLOWED_TOP = {"version", "suppress", "suppress_groups", "severity", "params", "environments", "rules", "description"}
_ALLOWED_WHEN = {
    "exception_kind",
    "message",
    "log_signal",
    "config_equals",
    "config_missing",
    "min_failed_tasks",
    "platform_kind",
    "app_failed",
}


@dataclass
class Policy:
    suppress: set[str] = field(default_factory=set)
    suppress_groups: set[str] = field(default_factory=set)
    severity: dict[str, Severity] = field(default_factory=dict)
    params: dict[str, dict[str, Any]] = field(default_factory=dict)
    rules: list[Rule] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def merge(self, other: Policy) -> Policy:
        self.suppress |= other.suppress
        self.suppress_groups |= other.suppress_groups
        self.severity.update(other.severity)
        for rid, p in other.params.items():
            self.params.setdefault(rid, {}).update(p)
        self.rules.extend(other.rules)
        self.sources.extend(other.sources)
        return self


def load_policy(path: str | Path, *, environment: str | None = None) -> Policy:
    doc = safe_load_yaml(Path(path))
    return policy_from_dict(doc or {}, source=str(path), environment=environment)


def policy_from_dict(doc: dict[str, Any], *, source: str = "<dict>", environment: str | None = None) -> Policy:
    if not isinstance(doc, dict):
        raise ConfigurationError(f"{source}: a policy must be a mapping")
    unknown = set(doc) - _ALLOWED_TOP
    if unknown:
        raise ConfigurationError(f"{source}: unknown policy keys {sorted(unknown)}")
    if int(doc.get("version", 1)) != 1:
        raise ConfigurationError(f"{source}: unsupported policy version {doc.get('version')}")
    pol = Policy(sources=[source])
    _apply(pol, doc, source)
    envs = doc.get("environments") or {}
    if environment and environment in envs:
        _apply(pol, envs[environment] or {}, f"{source}#{environment}")
    for i, rd in enumerate(doc.get("rules") or []):
        pol.rules.append(declarative_rule(rd, f"{source}#rules[{i}]"))
    return pol


def _apply(pol: Policy, doc: dict[str, Any], source: str) -> None:
    pol.suppress |= {str(x) for x in doc.get("suppress") or []}
    pol.suppress_groups |= {str(x) for x in doc.get("suppress_groups") or []}
    for rid, sev in (doc.get("severity") or {}).items():
        try:
            pol.severity[str(rid)] = Severity(str(sev).lower())
        except ValueError as exc:
            raise ConfigurationError(f"{source}: invalid severity {sev!r} for {rid}") from exc
    for rid, params in (doc.get("params") or {}).items():
        if not isinstance(params, dict):
            raise ConfigurationError(f"{source}: params for {rid} must be a mapping")
        pol.params.setdefault(str(rid), {}).update(params)


def declarative_rule(rd: dict[str, Any], source: str) -> Rule:
    """Build a rule from YAML. Conditions are evaluated by fixed code; nothing in the YAML runs."""
    if not isinstance(rd, dict):
        raise ConfigurationError(f"{source}: a rule must be a mapping")
    when = rd.get("when") or {}
    if not isinstance(when, dict) or not when:
        raise ConfigurationError(f"{source}: rule needs a non-empty 'when'")
    bad = set(when) - _ALLOWED_WHEN
    if bad:
        raise ConfigurationError(f"{source}: unknown conditions {sorted(bad)}; allowed: {sorted(_ALLOWED_WHEN)}")
    from ..exception_intelligence.catalog import BY_ID as KINDS
    from ..sources.logs import SIGNALS_BY_ID

    for key, known, what in (("exception_kind", KINDS, "failure kinds"), ("log_signal", SIGNALS_BY_ID, "log signals")):
        names = when.get(key) or []
        if isinstance(names, str):
            names = when[key] = [names]
        unknown_names = sorted({str(n) for n in names} - set(known))
        if unknown_names:
            raise ConfigurationError(
                f"{source}: unknown {what} {unknown_names}; `sparkforensics rules kinds` lists failure kinds, `--signals` the log signals"
            )
    try:
        category = Category(str(rd.get("category", "unknown")))
    except ValueError:
        category = Category.UNKNOWN
    rx = re.compile(str(when["message"]), re.IGNORECASE) if when.get("message") else None
    requires = {"events"}
    if when.get("log_signal"):
        requires = {"logs"}
    elif when.get("platform_kind"):
        requires = {"platform"}
    elif when.get("exception_kind") or rx is not None:
        requires = {"exceptions"}
    try:
        spec = RuleSpec(
            id=str(rd["id"]),
            name=str(rd.get("name", rd["id"])),
            category=category,
            severity=Severity(str(rd.get("severity", "medium")).lower()),
            confidence=float(rd.get("confidence", 0.7)),
            description=str(rd.get("description", "")),
            hypothesis=str(rd.get("hypothesis") or f"custom-{str(rd['id']).lower()}"),
            remediation=str(rd.get("remediation", "")),
            verification=str(rd.get("verification", "")),
            requires=frozenset(requires),
            role=FindingRole(str(rd.get("role", "cause"))),
            groups=tuple(rd.get("groups") or ("custom",)),
            priority=int(rd.get("priority", 500)),
            version=str(rd.get("version", "1")),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ConfigurationError(f"{source}: invalid rule definition: {exc}") from exc

    def check(ctx: RuleContext) -> Iterator[Finding]:
        evidence: list[str | None] = []
        reasons: list[str] = []
        kinds = list(when.get("exception_kind") or [])
        if kinds or rx is not None:
            groups = ctx.exceptions.with_kind(*kinds) if kinds else ctx.exceptions.sorted_groups()
            if rx is not None:
                groups = [g for g in groups if rx.search(g.message) or rx.search(g.representative.class_name)]
            if not groups:
                return
            for g in groups[:3]:
                evidence += ctx.group_evidence(g, 4)
            reasons.append(f"{sum(g.count for g in groups)} matching exception(s)")
        if when.get("log_signal"):
            recs = [r for s in when["log_signal"] for r in ctx.log_records(str(s))]
            if not recs:
                return
            evidence += [ctx.log_evidence(r) for r in recs[:5]]
            reasons.append(f"{len(recs)} log record(s) with signal {when['log_signal']}")
        if when.get("platform_kind"):
            evs = [e for e in ctx.platform_events if e.kind in set(when["platform_kind"])]
            if not evs:
                return
            evidence += [ctx.platform_evidence(e) for e in evs[:5]]
            reasons.append(f"{len(evs)} platform event(s)")
        for k, v in (when.get("config_equals") or {}).items():
            if ctx.conf(str(k)) != str(v):
                return
            reasons.append(f"{k}={v}")
            evidence.append(ctx.ev("env"))
        for k in when.get("config_missing") or []:
            if ctx.conf(str(k)) is not None:
                return
            reasons.append(f"{k} not set")
            evidence.append(ctx.ev("env"))
        if when.get("min_failed_tasks") is not None:
            n = sum(s.failed for s in ctx.model.stages)
            if n < int(when["min_failed_tasks"]):
                return
            reasons.append(f"{n} failed tasks")
        if when.get("app_failed") and not ctx.model.failed_jobs:
            return
        if not evidence:
            evidence.append(ctx.ev("app"))
        yield ctx.finding("application", f"{spec.name}: " + "; ".join(reasons), evidence=evidence)

    return Rule(spec=spec, check=check, origin=source)
