"""Shared building blocks for the built-in rules."""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from ..exception_intelligence.analyzer import ExceptionGroup
from ..exception_intelligence.catalog import BY_ID
from ..models.common import Category, Severity
from ..models.findings import Finding
from ..utils.units import fmt_bytes, fmt_ms, fmt_pct
from .base import Rule, rule
from .context import RuleContext

__all__ = ["exception_rule", "fmt_bytes", "fmt_ms", "fmt_pct", "group_summary", "occurrence_confidence"]

_FAILING_SOURCES = {"task", "job", "stage", "sql", "streaming", "user"}


def occurrence_confidence(base: float, group: ExceptionGroup, kinds: Iterable[str]) -> float:
    """Base confidence adjusted for how the kind was matched and how often it occurred."""
    basis = group.best_basis(*kinds)
    adj = {"error-class": 0.05, "exception-class": 0.0, "message": -0.1}.get(basis or "", -0.15)
    freq = min(0.08, 0.02 * math.log2(max(1, group.count)))
    return max(0.05, min(0.99, base + adj + freq))


def group_summary(group: ExceptionGroup, *, limit: int = 160) -> str:
    rc = group.representative.root_cause
    ec = f" [{rc.error_class}]" if rc.error_class else ""
    msg = " ".join(group.message.split())[:limit]
    where = []
    if group.stages:
        where.append("stage(s) " + ", ".join(sorted(group.stages)[:5]))
    execs = {e for e in group.executors if e}
    if execs:
        where.append(f"{len(execs)} executor(s)")
    loc = f" in {'; '.join(where)}" if where else ""
    return f'{group.count} occurrence(s) of {rc.simple_name}{ec}{loc}: "{msg}"'


Refine = Callable[[RuleContext, list[ExceptionGroup], dict[str, Any]], dict[str, Any] | None]


def exception_rule(
    id: str,
    name: str,
    *,
    kinds: tuple[str, ...],
    hypothesis: str,
    category: Category,
    severity: Severity,
    confidence: float,
    description: str,
    remediation: str,
    verification: str,
    scope: str | None = None,
    refine: Refine | None = None,
    requires: Iterable[str] = ("exceptions",),
    **kwargs: Any,
) -> Rule:
    """A rule that fires when exceptions of the given failure kinds were observed.

    ``refine`` may adjust the finding (confidence, summary, contradicting evidence...) or return
    ``None`` to suppress it when rule-specific conditions are not met.
    """
    kwargs.setdefault(
        "confidence_note",
        "base confidence; +0.05 when matched by Spark error class, -0.1 when matched "
        "only by message text; up to +0.08 for repeated occurrences",
    )
    kwargs.setdefault(
        "contradiction",
        "the exception occurs only in tasks that later succeeded, or only after the job had already failed",
    )

    @rule(
        id,
        name,
        category=category,
        severity=severity,
        confidence=confidence,
        description=description,
        requires=requires,
        hypothesis=hypothesis,
        remediation=remediation,
        verification=verification,
        **kwargs,
    )
    def check(ctx: RuleContext) -> Iterator[Finding]:
        groups = ctx.groups_with(*kinds)
        if scope is not None:
            groups = [g for g in groups if scope in g.scopes]
        if not groups:
            return
        top = groups[0]
        evidence: list[str | None] = []
        for g in groups[:4]:
            evidence += ctx.group_evidence(g, 6)
        conf = max(occurrence_confidence(confidence, g, kinds) for g in groups)
        basis = top.best_basis(*kinds)
        failing = any(g.sources & _FAILING_SOURCES for g in groups)
        stages = sorted({s for g in groups for s in g.stages})
        execs = sorted({e for g in groups for e in g.executors})
        spec: dict[str, Any] = {
            "subject": f"stage {stages[0]}" if stages else (f"executor {execs[0]}" if execs else "application"),
            "summary": f"{BY_ID[kinds[0]].title if kinds[0] in BY_ID else name}: {group_summary(top)}"
            + (f" (+{len(groups) - 1} related signature(s))" if len(groups) > 1 else ""),
            "evidence": evidence,
            "contradicting": [],
            "confidence": conf,
            "confirming": failing and basis in ("error-class", "exception-class"),
            "components": {"stage": stages[0] if stages else None, "executor": execs[0] if len(execs) == 1 else None},
            "attributes": {
                "fingerprints": [g.fingerprint for g in groups[:10]],
                "kinds": sorted({k for g in groups for k in g.kind_ids if k in kinds}),
                "basis": basis,
                "occurrences": sum(g.count for g in groups),
                "executors": execs[:50],
                "stages": stages[:50],
                "distinct_partitions": sum(g.distinct_partitions for g in groups),
                "max_attempts_per_partition": max(g.partition_attempt_max for g in groups),
                "relevant_frame": top.relevant_frame.to_dict() if top.relevant_frame else None,
                "user_code": top.user_code,
                "sources": sorted({s for g in groups for s in g.sources}),
            },
            "severity": None,
        }
        if refine is not None:
            spec = refine(ctx, groups, spec)  # type: ignore[assignment]
            if spec is None:
                return
        yield ctx.finding(
            spec["subject"],
            spec["summary"],
            evidence=spec["evidence"],
            contradicting=spec["contradicting"],
            confidence=spec["confidence"],
            confirming=spec["confirming"],
            components=spec["components"],
            attributes=spec["attributes"],
            severity=spec.get("severity"),
            hypothesis=spec.get("hypothesis"),
            role=spec.get("role"),
        )

    return check
