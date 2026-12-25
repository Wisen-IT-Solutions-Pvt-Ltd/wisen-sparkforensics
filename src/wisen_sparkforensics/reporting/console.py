"""Terminal rendering with Rich. Every function prints and returns the same content as plain text."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from ..models.common import HypothesisStatus, InvestigationStatus, Severity
from ..utils.units import fmt_time

if TYPE_CHECKING:
    from ..comparison.comparator import ComparisonResult
    from ..exception_intelligence.analyzer import ExceptionAnalysisResult
    from ..models.incident import Incident

_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_STATUS_STYLE = {
    HypothesisStatus.CONFIRMED: "bold green",
    HypothesisStatus.PROBABLE: "green",
    HypothesisStatus.POSSIBLE: "yellow",
    HypothesisStatus.CONTRIBUTING: "cyan",
    HypothesisStatus.SYMPTOM: "dim",
    HypothesisStatus.INSUFFICIENT: "dim",
}


def _console(console: Any) -> tuple[Console, Console]:
    """(console to print to, recording console) - output goes to both."""
    rec = Console(record=True, width=120, file=_Null(), color_system=None)  # type: ignore[arg-type]
    return (console or Console()), rec


class _Null:
    def write(self, _s: str) -> int:
        return 0

    def flush(self) -> None:
        pass


def _emit(out: Console, rec: Console, *renderables: Any) -> str:
    for r in renderables:
        out.print(r)
        rec.print(r)
    return rec.export_text()


def print_summary(inc: Incident, *, console: Any = None) -> str:
    out, rec = _console(console)
    c = inc.classification
    status = inc.status.value
    lines = [
        f"[bold]{escape(inc.title)}[/bold]",
        f"incident {inc.id}  |  investigation {inc.investigation_id}  |  status [bold]{status}[/bold]  |  mode {inc.mode.value}",
        f"application {escape(inc.application_name or '?')} ({inc.application_id or '?'})  |  Spark {inc.spark_version or '?'}",
        f"classification: [bold]{escape(c.primary_label)}[/bold]"
        + (f" (also: {', '.join(c.secondary)})" if c.secondary else "")
        + f"  |  severity [{_SEV_STYLE[c.severity]}]{c.severity.value}[/]",
        f"impact: {escape(c.impact_summary)}",
    ]
    if inc.failure_signature:
        lines.append(f"failure signature: {inc.failure_signature}")
    parts: list[Any] = [Panel("\n".join(lines), title="wisen-sparkforensics", expand=False)]
    if inc.status is InvestigationStatus.INCONCLUSIVE:
        parts.append(
            "[yellow]Inconclusive: the evidence does not support any root cause at 'possible' or above.[/yellow]"
        )
    roots = inc.root_causes[:3]
    if roots:
        t = Table(title="Top root-cause hypotheses", show_lines=False)
        for col in ("#", "status", "confidence", "hypothesis", "evidence"):
            t.add_column(col)
        for h in roots:
            t.add_row(
                str(h.rank),
                f"[{_STATUS_STYLE[h.status]}]{h.status.value}[/]",
                f"{h.confidence:.0%}",
                escape(h.title),
                str(len(h.supporting_evidence))
                + (f" / {len(h.contradictory_evidence)} against" if h.contradictory_evidence else ""),
            )
        parts.append(t)
    if inc.limitations:
        parts.append(
            "[bold]Limitations[/bold]\n" + "\n".join(f"  - {escape(lim.message)}" for lim in inc.limitations[:8])
        )
    return _emit(out, rec, *parts)


def print_root_causes(inc: Incident, *, console: Any = None) -> str:
    out, rec = _console(console)
    parts: list[Any] = []
    if not inc.hypotheses:
        parts.append("No hypotheses: no diagnostic rule produced a cause.")
    ev = inc.evidence_by_id()
    for h in inc.hypotheses:
        if h.status is HypothesisStatus.SYMPTOM and h.explained_by:
            continue
        body = [
            f"[{_STATUS_STYLE[h.status]}]{h.status.value}[/] | confidence {h.confidence:.0%} | category {h.category.value}"
            + (" | initiating" if h.initiating else ""),
            escape(h.description[:600]),
        ]
        if h.explained_by:
            body.append("explained by: " + ", ".join(h.explained_by))
        if h.explains:
            body.append("explains: " + ", ".join(h.explains))
        body.append("[bold]supporting evidence[/bold]")
        for e in h.supporting_evidence[:5]:
            rec_ = ev.get(e)
            if rec_:
                body.append(f"  - {e} [{rec_.source_type.value}, {rec_.origin.value}] {escape(rec_.summary[:160])}")
        if h.contradictory_evidence:
            body.append("[bold]contradictory evidence[/bold]")
            for e in h.contradictory_evidence[:5]:
                rec_ = ev.get(e)
                if rec_:
                    body.append(f"  - {e} {escape(rec_.summary[:160])}")
        if h.alternatives:
            body.append("alternatives: " + ", ".join(h.alternatives))
        body.append("[dim]confidence: " + escape("; ".join(h.confidence_explanation[:6])) + "[/dim]")
        if h.verification:
            body.append("verify: " + escape(h.verification))
        parts.append(Panel("\n".join(body), title=f"{h.rank}. {escape(h.title)}", expand=False))
    return _emit(out, rec, *parts)


def print_timeline(inc: Incident, *, console: Any = None, limit: int = 60) -> str:
    out, rec = _console(console)
    t = Table(title=f"Timeline ({len(inc.timeline.events)} events)")
    for col in ("time (UTC)", "q", "lane", "event"):
        t.add_column(col)
    interesting = [
        e
        for e in inc.timeline.events
        if e.severity.rank >= Severity.MEDIUM.rank or e.kind in ("application-start", "application-end", "job")
    ]
    for e in interesting[:limit]:
        t.add_row(
            fmt_time(e.time_ms) if e.time_ms else "-",
            e.quality.value[0],
            e.lane,
            f"[{_SEV_STYLE[e.severity]}]{escape(e.label[:110])}[/]",
        )
    notes = "\n".join(f"note: {n}" for n in inc.timeline.notes)
    return _emit(out, rec, t, *([notes] if notes else []))


def print_evidence(inc: Incident, *, console: Any = None, limit: int = 50) -> str:
    out, rec = _console(console)
    t = Table(title=f"Evidence ({len(inc.evidence)} records)")
    for col in ("id", "origin", "source", "time", "category", "summary"):
        t.add_column(col)
    for e in sorted(inc.evidence, key=lambda x: (x.event_time_ms is None, x.event_time_ms or 0))[:limit]:
        t.add_row(
            e.id,
            e.origin.value,
            e.source_type.value,
            fmt_time(e.event_time_ms) if e.event_time_ms else "-",
            e.category,
            escape(e.summary[:90]),
        )
    return _emit(out, rec, t)


def print_recommendations(inc: Incident, *, console: Any = None) -> str:
    out, rec = _console(console)
    parts: list[Any] = []
    for r in inc.recommendations:
        parts.append(
            Panel(
                f"{escape(r.proposal)}\n[dim]kind {r.kind} | risk {r.risk.value} | complexity {r.complexity.value}[/dim]\n"
                f"verify: {escape(r.verification)}\nrollback: {escape(r.rollback)}\n[italic]{escape(r.caveat)}[/italic]",
                title=f"{r.id}: {escape(r.title)}",
                expand=False,
            )
        )
    if not parts:
        parts.append("No recommendations.")
    return _emit(out, rec, *parts)


def print_cause_chain(res: ExceptionAnalysisResult, *, console: Any = None) -> str:
    out, rec = _console(console)
    lines = []
    for i, e in enumerate(res.cause_chain):
        ec = f" [{e.error_class}]" if e.error_class else ""
        lines.append(
            f"{'  ' * i}{'caused by ' if i else ''}{e.class_name}{escape(ec)}: {escape(e.message.splitlines()[0][:160] if e.message else '')}"
        )
    if res.relevant_frame:
        f = res.relevant_frame
        lines.append(
            f"relevant frame: {f.module}:{f.line or '?'} {f.function}" + (" (user code)" if f.user_code else "")
        )
    lines.append(f"fingerprint {res.fingerprint} | category {res.category.value} | severity {res.severity.value}")
    return _emit(out, rec, Panel("\n".join(lines) or "no exception found", title="Cause chain", expand=False))


def print_exception_recommendations(res: ExceptionAnalysisResult, *, console: Any = None) -> str:
    out, rec = _console(console)
    if not res.recommendations:
        return _emit(out, rec, "No known failure kind matched; inspect the relevant frame and message.")
    t = Table(title="Recommendations")
    for col in ("kind", "matched by", "recommendation"):
        t.add_column(col)
    for r in res.recommendations:
        t.add_row(r["title"], r["basis"], escape(r["recommendation"]))
    return _emit(out, rec, t)


def print_comparison(cmp: ComparisonResult, *, console: Any = None, limit: int = 25) -> str:
    out, rec = _console(console)
    parts: list[Any] = []
    for w in cmp.warnings:
        parts.append(f"[yellow]warning: {escape(w)}[/yellow]")
    t = Table(title=f"Significant changes ({cmp.baseline.label or 'baseline'} -> {cmp.candidate.label or 'candidate'})")
    for col in ("relevance", "area", "change"):
        t.add_column(col)
    for c in cmp.significant[:limit]:
        t.add_row(f"{c.relevance:.2f}", c.area, escape(c.description))
    parts.append(t if cmp.significant else "No significant changes.")
    return _emit(out, rec, *parts)


def print_report(report: Any, *, console: Any = None, title: str = "Report") -> str:
    """Generic renderer for focused analyzer reports (dict-like)."""
    out, rec = _console(console)
    data = report if isinstance(report, dict) else getattr(report, "to_dict", lambda: {})()
    t = Table(title=title)
    t.add_column("field")
    t.add_column("value")
    for k, v in data.items():
        t.add_row(str(k), escape(str(v)[:200]))
    return _emit(out, rec, t)
