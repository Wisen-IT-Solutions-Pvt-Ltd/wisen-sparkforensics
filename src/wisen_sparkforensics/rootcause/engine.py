"""Explainable root-cause analysis over rule findings.

Steps (every step writes a line into ``confidence_explanation``):

1. **Assemble** hypotheses from findings with role cause/contributing/symptom, grouped by key.
2. **Support**: combine the supporting findings' confidences as independent evidence
   (``1 - prod(1 - c_i * w_i)``, ``w_i`` = weakest reliability of the finding's evidence).
3. **Contradiction**: findings with role *contradicts* naming the hypothesis reduce confidence
   (``x (1 - 0.6 c)``) and are listed as contradictory evidence.
4. **Causal ordering**: when hypothesis A is registered as explaining B and A's first evidence is
   not later than B's (within the clock-skew tolerance), B is marked as explained by A. Symptoms
   that are explained are reported as symptoms; causes that are explained become contributing
   or downstream causes. Timing that contradicts a link is noted, and the link is not applied.
5. **Status**: confirmed (a confirming finding, confidence >= 0.9, no contradiction), probable
   (>= 0.7), possible (>= 0.4), otherwise insufficient evidence; contributing-only hypotheses
   are contributing factors; symptom hypotheses are symptoms.
6. **Ranking, alternatives, contributing factors**. If nothing reaches *possible* the
   investigation is inconclusive.

Correlation is never promoted to causation: links come only from the registry of known Spark
failure mechanisms, and they are applied only when the recorded times agree.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from ..evidence.store import EvidenceStore
from ..models.common import FindingRole, HypothesisStatus, Reliability
from ..models.findings import Finding, RootCauseHypothesis
from .hypotheses import info

_STATUS_ORDER = {
    HypothesisStatus.CONFIRMED: 0,
    HypothesisStatus.PROBABLE: 1,
    HypothesisStatus.POSSIBLE: 2,
    HypothesisStatus.CONTRIBUTING: 3,
    HypothesisStatus.INSUFFICIENT: 4,
    HypothesisStatus.SYMPTOM: 5,
}

RankingStrategy = Callable[[list[RootCauseHypothesis]], list[RootCauseHypothesis]]


def default_ranking(hyps: list[RootCauseHypothesis]) -> list[RootCauseHypothesis]:
    return sorted(
        hyps, key=lambda h: (_STATUS_ORDER[h.status], not h.initiating, -h.confidence, h.first_seen_ms or 0, h.key)
    )


@dataclass
class RootCauseConfig:
    confirmed: float = 0.9
    probable: float = 0.7
    possible: float = 0.4
    contradiction_weight: float = 0.6
    skew_tolerance_ms: int = 5000
    ranking: RankingStrategy = field(default=default_ranking)


@dataclass
class _Acc:
    key: str
    findings: list[Finding] = field(default_factory=list)
    contra: list[Finding] = field(default_factory=list)

    @property
    def causes(self) -> list[Finding]:
        return [f for f in self.findings if f.role is FindingRole.CAUSE]

    @property
    def first_ms(self) -> int | None:
        ts = [f.time_ms for f in self.findings if f.time_ms is not None]
        return min(ts) if ts else None


class RootCauseEngine:
    def __init__(self, config: RootCauseConfig | None = None) -> None:
        self.cfg = config or RootCauseConfig()

    def _weight(self, f: Finding, store: EvidenceStore | None) -> float:
        if store is None or not f.evidence_ids:
            return Reliability.MEDIUM.weight if not f.evidence_ids else 1.0
        rels = [store.get(e).reliability.weight for e in f.evidence_ids if store.get(e) is not None]  # type: ignore[union-attr]
        return max(rels) if rels else Reliability.LOW.weight

    def analyze(self, findings: Iterable[Finding], store: EvidenceStore | None = None) -> list[RootCauseHypothesis]:
        cfg = self.cfg
        accs: dict[str, _Acc] = {}
        contras: list[Finding] = []
        for f in findings:
            if f.role in (FindingRole.CAUSE, FindingRole.CONTRIBUTING, FindingRole.SYMPTOM) and f.hypothesis:
                accs.setdefault(f.hypothesis, _Acc(f.hypothesis)).findings.append(f)
            elif f.role is FindingRole.CONTRADICTS:
                contras.append(f)
        for c in contras:
            for key in c.attributes.get("contradicts", []):
                if key in accs:
                    accs[key].contra.append(c)

        hyps: dict[str, RootCauseHypothesis] = {}
        for key, acc in accs.items():
            meta = info(key)
            expl: list[str] = []
            prod = 1.0
            for f in sorted(acc.findings, key=lambda x: -x.confidence):
                w = self._weight(f, store)
                factor = 0.5 if f.role is FindingRole.CONTRIBUTING else 1.0
                prod *= 1 - f.confidence * w * factor
                expl.append(
                    f"{f.rule_id} ({f.role.value}) supports with {f.confidence:.2f} x reliability {w:.2f}"
                    + (" x 0.5 (contributing)" if factor < 1 else "")
                )
            conf = 1 - prod
            for c in acc.contra:
                conf *= 1 - cfg.contradiction_weight * c.confidence
                expl.append(
                    f"{c.rule_id} contradicts ({c.confidence:.2f}): x {1 - cfg.contradiction_weight * c.confidence:.2f}"
                )
            only_symptom = all(f.role is FindingRole.SYMPTOM for f in acc.findings)
            only_contrib = all(f.role is FindingRole.CONTRIBUTING for f in acc.findings)
            comps = sorted({f.subject for f in acc.findings if f.subject})
            hyps[key] = RootCauseHypothesis(
                id=f"RC-{key}",
                key=key,
                title=meta.title if meta.title else acc.findings[0].title,
                description=" ".join(dict.fromkeys(f.summary for f in acc.findings))[:2000],
                category=meta.category if meta.category.value != "unknown" else acc.findings[0].category,
                status=HypothesisStatus.SYMPTOM
                if (only_symptom or meta.symptom)
                else (HypothesisStatus.CONTRIBUTING if only_contrib else HypothesisStatus.POSSIBLE),
                confidence=round(conf, 3),
                confidence_explanation=expl,
                affected_components=comps[:20],
                supporting_findings=[f.id for f in acc.findings],
                supporting_evidence=list(dict.fromkeys(e for f in acc.findings for e in f.evidence_ids))[:50],
                contradictory_evidence=list(
                    dict.fromkeys(
                        [e for f in acc.findings for e in f.contradicting_evidence_ids]
                        + [e for c in acc.contra for e in c.evidence_ids]
                    )
                )[:50],
                contradictory_findings=[c.id for c in acc.contra],
                first_seen_ms=acc.first_ms,
                verification=meta.verification or next((f.verification for f in acc.findings if f.verification), ""),
                prevention=meta.prevention,
            )
            if store is not None:
                recs = (store.get(e) for e in hyps[key].supporting_evidence)
                hyps[key].evidence_sources = sorted({r.source_type.value for r in recs if r is not None})
            if any(f.contradicting_evidence_ids for f in acc.findings):
                expl.append(
                    "supporting rules also recorded evidence against this hypothesis (already reflected in their confidence)"
                )

        # ---------------------------------------------------------- causal ordering
        tol = cfg.skew_tolerance_ms
        for a in hyps.values():
            for b in hyps.values():
                if a.key == b.key or b.key not in info(a.key).explains:
                    continue
                ta, tb = a.first_seen_ms, b.first_seen_ms
                if ta is not None and tb is not None and ta > tb + tol:
                    b.confidence_explanation.append(
                        f"{a.key} is a known cause of this, but its first evidence is {(ta - tb) / 1000:.1f} s later; link not applied"
                    )
                    continue
                if a.status is HypothesisStatus.SYMPTOM and b.status is not HypothesisStatus.SYMPTOM:
                    continue
                if a.id not in b.explained_by:
                    b.explained_by.append(a.id)
                if b.id not in a.explains:
                    a.explains.append(b.id)
                timing = "same time window" if ta is None or tb is None else f"{(tb - ta) / 1000:+.1f} s"
                b.confidence_explanation.append(f"explained by {a.key} ({timing})")
                a.confidence_explanation.append(f"explains {b.key}")
        for h in hyps.values():
            if h.status is HypothesisStatus.SYMPTOM:
                continue
            upstream = [
                hyps[x[3:]]
                for x in h.explained_by
                if x[3:] in hyps and hyps[x[3:]].status is not HypothesisStatus.SYMPTOM
            ]
            if (
                upstream
                and h.status is HypothesisStatus.POSSIBLE
                and max(u.confidence for u in upstream) >= 0.8 * h.confidence
            ):
                h.status = HypothesisStatus.CONTRIBUTING
                h.confidence_explanation.append(
                    "downstream of "
                    + ", ".join(u.key for u in upstream)
                    + "; reported as a contributing (intermediate) cause"
                )
        for h in hyps.values():
            h.initiating = h.status not in (HypothesisStatus.SYMPTOM,) and not any(
                x[3:] in hyps and hyps[x[3:]].status not in (HypothesisStatus.SYMPTOM,) for x in h.explained_by
            )

        # ---------------------------------------------------------- status
        for h in hyps.values():
            if h.status in (HypothesisStatus.SYMPTOM, HypothesisStatus.CONTRIBUTING):
                continue
            confirming = any(f.confirming for f in findings_by_id(accs[h.key].findings).values())
            if (
                confirming
                and h.confidence >= cfg.confirmed
                and not h.contradictory_findings
                and not h.contradictory_evidence
            ):
                h.status = HypothesisStatus.CONFIRMED
                h.confidence_explanation.append(
                    "confirmed: the evidence states this cause directly and nothing contradicts it"
                )
            elif h.confidence >= cfg.probable:
                h.status = HypothesisStatus.PROBABLE
            elif h.confidence >= cfg.possible:
                h.status = HypothesisStatus.POSSIBLE
            else:
                h.status = HypothesisStatus.INSUFFICIENT
                h.confidence_explanation.append(f"below the 'possible' threshold {cfg.possible}")

        # ---------------------------------------------------------- alternatives & contributing factors
        roots = [
            h
            for h in hyps.values()
            if h.status in (HypothesisStatus.CONFIRMED, HypothesisStatus.PROBABLE, HypothesisStatus.POSSIBLE)
        ]
        for h in roots:
            h.alternatives = [o.id for o in roots if o.id != h.id and not (o.id in h.explains or h.id in o.explains)][
                :5
            ]
        contrib = [h for h in hyps.values() if h.status is HypothesisStatus.CONTRIBUTING]
        for h in roots:
            h.contributing_factors = [
                f
                for c in contrib
                for f in c.supporting_findings
                if c.id in h.explains
                or h.id in c.explains
                or set(c.affected_components) & set(h.affected_components)
                or c.category == h.category
            ][:10]
        ranked = cfg.ranking(list(hyps.values()))
        for i, h in enumerate(ranked, 1):
            h.rank = i
        return ranked


def findings_by_id(findings: Iterable[Finding]) -> dict[str, Finding]:
    return {f.id: f for f in findings}


def is_inconclusive(hyps: list[RootCauseHypothesis]) -> bool:
    return not any(
        h.status in (HypothesisStatus.CONFIRMED, HypothesisStatus.PROBABLE, HypothesisStatus.POSSIBLE) for h in hyps
    )
