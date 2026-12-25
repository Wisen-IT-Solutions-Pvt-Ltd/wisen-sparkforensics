"""Rule engine: ordering, dependencies, suppression, applicability, isolation, tracing, profiling."""

from __future__ import annotations

import time
from collections.abc import Iterable

from ..models.findings import Finding, RuleTrace
from ..utils.logging import get_logger
from .base import Rule
from .context import RuleContext
from .policy import Policy

log = get_logger("rules")


def _version_ok(rule: Rule, version: str | None) -> bool | None:
    if rule.spec.min_spark is None:
        return True
    from ..analyzers.dependencies import spark_minor

    mv = spark_minor(version)
    if mv is None:
        return None
    return mv >= rule.spec.min_spark


class RuleEngine:
    def __init__(self, rules: Iterable[Rule], policy: Policy | None = None, *, environment: str | None = None) -> None:
        self.policy = policy or Policy()
        all_rules = {r.id: r for r in rules}
        for r in self.policy.rules:
            all_rules[r.id] = r
        self.rules = sorted(all_rules.values(), key=lambda r: (r.spec.priority, r.id))
        self.environment = environment

    def run(self, ctx: RuleContext) -> tuple[list[Finding], list[RuleTrace]]:
        findings: list[Finding] = []
        traces: list[RuleTrace] = []
        status: dict[str, str] = {}
        ctx._params = {**ctx._params, **self.policy.params}
        version = ctx.model.app.spark_version
        for r in self.rules:
            spec = r.spec
            reason = ""
            if spec.id in self.policy.suppress or set(spec.groups) & self.policy.suppress_groups:
                reason = "suppressed by policy"
                st = "suppressed"
            elif spec.environments and self.environment not in spec.environments:
                reason = f"only for environments {list(spec.environments)}"
                st = "skipped"
            elif missing := [d for d in spec.depends_on if status.get(d) not in ("fired", "passed")]:
                reason = f"depends on {missing} which did not run"
                st = "skipped"
            elif not ctx.has(*spec.requires):
                reason = "missing evidence: " + ", ".join(sorted(set(spec.requires) - ctx.available))
                st = "skipped"
            elif _version_ok(r, version) is False:
                reason = f"needs Spark {spec.spark_versions}"
                st = "skipped"
            else:
                st = ""
            if st:
                status[spec.id] = st
                traces.append(RuleTrace(rule_id=spec.id, status=st, reason=reason))
                continue
            ctx.current = r
            t0 = time.perf_counter()
            try:
                out = list(r.check(ctx))
            except Exception as exc:  # noqa: BLE001 - one failing rule must not stop an investigation
                dt = (time.perf_counter() - t0) * 1000
                log.warning("rule %s failed: %s", spec.id, exc)
                status[spec.id] = "error"
                traces.append(
                    RuleTrace(
                        rule_id=spec.id, status="error", reason=f"{type(exc).__name__}: {exc}"[:300], duration_ms=dt
                    )
                )
                continue
            finally:
                ctx.current = None
            dt = (time.perf_counter() - t0) * 1000
            sev = self.policy.severity.get(spec.id)
            for f in out:
                if sev is not None:
                    f.severity = sev
                f.attributes.setdefault("rule_origin", r.origin)
            findings.extend(out)
            status[spec.id] = "fired" if out else "passed"
            traces.append(
                RuleTrace(rule_id=spec.id, status=status[spec.id], duration_ms=round(dt, 3), findings=len(out))
            )
        return _dedupe(findings), traces


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for f in findings:
        prev = seen.get(f.id)
        if prev is None or f.confidence > prev.confidence:
            seen[f.id] = f
    return list(seen.values())
