"""``sparkforensics`` command line.

Exit codes: 0 success; 1 unexpected error; 2 usage error; 3 evidence could not be read;
4 integrity verification failed; 5 optional dependency missing; 6 authorization required;
10 an incident at or above ``--fail-on`` severity was found (CI gates).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer
import yaml
from rich.console import Console
from rich.table import Table

from .._version import __version__
from ..config import ForensicsConfig
from ..exceptions import (
    AuthorizationRequiredError,
    ConfigurationError,
    EvidenceSourceError,
    IntegrityError,
    OptionalDependencyError,
    SparkForensicsError,
)
from ..models.common import Severity
from ..models.incident import Incident
from ..utils.logging import configure_logging

EXIT_ERROR, EXIT_INPUT, EXIT_INTEGRITY, EXIT_DEPENDENCY, EXIT_AUTH, EXIT_INCIDENT = 1, 3, 4, 5, 6, 10

app = typer.Typer(
    name="sparkforensics",
    help="Forensic investigation and root cause analysis for Apache PySpark.",
    no_args_is_help=True,
    add_completion=True,
    pretty_exceptions_enable=False,
)
investigate_app = typer.Typer(help="Run an investigation.", no_args_is_help=True)
analyze_app = typer.Typer(help="Focused analyses (exception, memory, GC, shuffle).", no_args_is_help=True)
evidence_app = typer.Typer(help="Inspect and verify evidence.", no_args_is_help=True)
signatures_app = typer.Typer(help="Failure signature catalog.", no_args_is_help=True)
incidents_app = typer.Typer(help="Incident knowledge base.", no_args_is_help=True)
rules_app = typer.Typer(help="Diagnostic rule catalog.", no_args_is_help=True)
report_app = typer.Typer(help="Reports.", no_args_is_help=True)
bundle_app = typer.Typer(help="Portable investigation bundles.", no_args_is_help=True)
ai_app = typer.Typer(help="Optional AI assistant (disabled unless configured).", no_args_is_help=True)
for sub, name in (
    (investigate_app, "investigate"),
    (analyze_app, "analyze"),
    (evidence_app, "evidence"),
    (signatures_app, "signatures"),
    (incidents_app, "incidents"),
    (rules_app, "rules"),
    (report_app, "report"),
    (bundle_app, "bundle"),
    (ai_app, "ai"),
):
    app.add_typer(sub, name=name)


@dataclass
class State:
    output: str = "text"
    quiet: bool = False
    verbose: bool = False
    config: ForensicsConfig | None = None


state = State()
out = Console()
err = Console(stderr=True)


@app.callback()
def main_options(
    output: str = typer.Option("text", "--output", "-o", help="text, json or yaml", metavar="FORMAT"),
    json_: bool = typer.Option(False, "--json", help="Shortcut for --output json."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only errors and the machine-readable result."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose logging."),
    log_level: str = typer.Option("WARNING", "--log-level", help="DEBUG, INFO, WARNING, ERROR", metavar="LEVEL"),
    log_json: bool = typer.Option(False, "--log-json", help="Structured JSON logs on stderr."),
    config: Path | None = typer.Option(
        None, "--config", "-c", help="YAML configuration file.", exists=True, dir_okay=False, metavar="FILE"
    ),
) -> None:
    state.output = "json" if json_ else output.lower()
    if state.output not in ("text", "json", "yaml"):
        raise typer.BadParameter("--output must be text, json or yaml")
    state.quiet, state.verbose = quiet, verbose
    configure_logging("DEBUG" if verbose else log_level, json_output=log_json)
    state.config = ForensicsConfig.from_yaml(config) if config else ForensicsConfig()


def _write(text: str) -> None:
    try:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
        sys.stdout.flush()
    except (BrokenPipeError, OSError):  # the reader closed the pipe (e.g. | head)
        pass


def _emit(data: Any, text: Any = None) -> None:
    if state.output == "json":
        _write(json.dumps(data, default=str, indent=2))
    elif state.output == "yaml":
        _write(yaml.safe_dump(json.loads(json.dumps(data, default=str)), sort_keys=False))
    elif not state.quiet:
        if callable(text):
            text()
        elif text is not None:
            out.print(text, markup=False, highlight=False)


def _lines(lines: list[str]) -> None:
    for line in lines:
        out.print(line, markup=False, highlight=False)


def _fail(code: int, message: str) -> typer.Exit:
    err.print(f"[red]error:[/red] {message}")
    return typer.Exit(code)


def _guard(fn: Any) -> Any:
    try:
        return fn()
    except IntegrityError as exc:
        raise _fail(EXIT_INTEGRITY, str(exc)) from exc
    except OptionalDependencyError as exc:
        raise _fail(EXIT_DEPENDENCY, str(exc)) from exc
    except AuthorizationRequiredError as exc:
        raise _fail(EXIT_AUTH, str(exc)) from exc
    except (EvidenceSourceError, ConfigurationError, OSError) as exc:
        raise _fail(EXIT_INPUT, str(exc)) from exc
    except SparkForensicsError as exc:
        raise _fail(EXIT_ERROR, str(exc)) from exc


def _cfg() -> ForensicsConfig:
    return state.config or ForensicsConfig()


def _finish(inc: Incident, out_path: Path | None, fmt: str | None, fail_on: str | None, kb: Path | None = None) -> None:
    if kb is not None:
        from ..knowledgebase import IncidentKnowledgeBase

        with IncidentKnowledgeBase(kb) as k:
            k.add(inc)
    if out_path is not None:
        _guard(lambda: inc.export(out_path, format=fmt))
        if not state.quiet and state.output == "text":
            err.print(f"wrote {out_path}")
    _emit(
        inc.to_dict(include_execution=False) if state.output != "text" else None,
        lambda: (inc.summary(console=out), inc.show_root_causes(console=out) if state.verbose else None),
    )
    if fail_on:
        level = Severity(fail_on.lower())
        if inc.classification.severity.rank >= level.rank:
            raise typer.Exit(EXIT_INCIDENT)


def _spinner(msg: str) -> Any:
    from contextlib import nullcontext

    if state.quiet or state.output != "text" or not err.is_terminal:
        return nullcontext()
    return err.status(msg)


# ---------------------------------------------------------------------- investigate
_LOG = typer.Option(None, "--log", help="Driver/executor/application log (repeatable).", metavar="FILE")
_GC = typer.Option(None, "--gc-log", help="JVM GC log (repeatable).", metavar="FILE")
_PLAT = typer.Option(None, "--platform", help="Kubernetes/YARN/cloud export (repeatable).", metavar="FILE")
_OUT = typer.Option(None, "--out", help="Write a report (.html .json .md .txt .csv).", metavar="FILE")
_FMT = typer.Option(None, "--format", help="Report format when --out has no extension.", metavar="FORMAT")
_FAIL = typer.Option(
    None, "--fail-on", help="Exit 10 when severity is at least this (critical/high/medium/low).", metavar="SEVERITY"
)
_KB = typer.Option(None, "--kb", help="Store the incident in this knowledge base.", metavar="DB")


@investigate_app.command("eventlog")
def investigate_eventlog(
    path: Path = typer.Argument(
        ..., exists=True, help="Event log file, rolling-log directory or folder of logs.", metavar="PATH"
    ),
    app_id: str | None = typer.Option(None, "--app-id", metavar="APP_ID"),
    log: list[Path] = _LOG,
    gc_log: list[Path] = _GC,
    platform: list[Path] = _PLAT,
    progress: list[Path] = typer.Option(
        None, "--progress", help="Streaming progress JSON (repeatable).", metavar="FILE"
    ),
    baseline: Path | None = typer.Option(
        None, "--baseline", help="Baseline run: event log, incident JSON, bundle or run summary.", metavar="PATH"
    ),
    policy: list[Path] = typer.Option(None, "--policy", help="YAML diagnostic policy (repeatable).", metavar="FILE"),
    out_path: Path | None = _OUT,
    fmt: str | None = _FMT,
    fail_on: str | None = _FAIL,
    kb: Path | None = _KB,
) -> None:
    """Investigate an application from its event log (offline)."""
    from ..forensics import _builder

    cfg = _cfg()
    cfg.policy_files = [*cfg.policy_files, *[str(p) for p in policy or []]]
    k = None
    if kb is not None:
        from ..knowledgebase import IncidentKnowledgeBase

        k = IncidentKnowledgeBase(kb)
    with _spinner("investigating..."):
        inv = _guard(
            lambda: _builder(
                cfg,
                k,
                event_log=path,
                app_id=app_id,
                logs=log,
                gc_logs=gc_log,
                platform=platform,
                streaming_progress=progress,
                baseline=baseline,
            )
        )
        inc = _guard(inv.run)
    if k is not None:
        k.add(inc)
        k.close()
    _finish(inc, out_path, fmt, fail_on)


@investigate_app.command("application")
def investigate_application(
    app_id: str = typer.Argument(..., metavar="APP_ID"),
    history_server: str | None = typer.Option(
        None, "--history-server", help="History Server or UI URL.", metavar="URL"
    ),
    event_log_dir: Path | None = typer.Option(None, "--event-log-dir", metavar="DIR"),
    log: list[Path] = _LOG,
    gc_log: list[Path] = _GC,
    platform: list[Path] = _PLAT,
    out_path: Path | None = _OUT,
    fmt: str | None = _FMT,
    fail_on: str | None = _FAIL,
    kb: Path | None = _KB,
) -> None:
    """Investigate an application by id (History Server REST API or an event-log directory)."""
    from ..forensics import SparkForensics

    if not history_server and not event_log_dir:
        raise _fail(2, "give --history-server or --event-log-dir")
    sf = SparkForensics(config=_cfg(), history_server=history_server, event_log_dir=event_log_dir)
    with _spinner("investigating..."):
        inc = _guard(lambda: sf.investigate(app_id, logs=log, gc_logs=gc_log, platform=platform))
    _finish(inc, out_path, fmt, fail_on, kb)


def _focused(
    kind: str,
    target: Any,
    event_log: Path | None,
    history_server: str | None,
    app_id: str | None,
    log: list[Path],
    gc_log: list[Path],
    platform: list[Path],
    out_path: Path | None,
) -> None:
    from ..forensics import ExecutorInvestigator, StageInvestigator, TaskInvestigator

    if event_log is None and history_server is None:
        raise _fail(2, "give --event-log or --history-server with --app-id")
    cls: Any = {"executor": ExecutorInvestigator, "stage": StageInvestigator, "task": TaskInvestigator}[kind]
    inv = cls(config=_cfg(), event_log=event_log, history_server=history_server)
    with _spinner(f"investigating {kind} {target}..."):
        rep = _guard(
            lambda: inv.investigate(target, logs=log, gc_logs=gc_log, platform=platform, application_id=app_id)
        )
    if out_path:
        rep.export(out_path)
    _emit(
        rep.to_dict(),
        lambda: (rep.summary(console=out), rep.show_timeline(console=out, limit=30), rep.show_findings(console=out)),
    )


@investigate_app.command("executor")
def investigate_executor(
    executor_id: str = typer.Option(..., "--executor-id", metavar="ID"),
    event_log: Path | None = typer.Option(None, "--event-log", exists=True, metavar="PATH"),
    history_server: str | None = typer.Option(None, "--history-server", metavar="URL"),
    app_id: str | None = typer.Option(None, "--app-id", metavar="APP_ID"),
    log: list[Path] = _LOG,
    gc_log: list[Path] = _GC,
    platform: list[Path] = _PLAT,
    out_path: Path | None = _OUT,
) -> None:
    """Investigate one executor: lifecycle, removal reason, failed tasks, platform evidence."""
    _focused(
        "executor", executor_id, event_log, history_server, app_id, log or [], gc_log or [], platform or [], out_path
    )


@investigate_app.command("stage")
def investigate_stage(
    stage_id: int = typer.Option(..., "--stage-id", metavar="ID"),
    event_log: Path | None = typer.Option(None, "--event-log", exists=True, metavar="PATH"),
    history_server: str | None = typer.Option(None, "--history-server", metavar="URL"),
    app_id: str | None = typer.Option(None, "--app-id", metavar="APP_ID"),
    log: list[Path] = _LOG,
    out_path: Path | None = _OUT,
) -> None:
    """Investigate one stage: attempts, failure kind, downstream impact."""
    _focused("stage", stage_id, event_log, history_server, app_id, log or [], [], [], out_path)


@investigate_app.command("task")
def investigate_task(
    task_id: int = typer.Option(..., "--task-id", metavar="ID"),
    event_log: Path = typer.Option(..., "--event-log", exists=True, metavar="PATH"),
    app_id: str | None = typer.Option(None, "--app-id", metavar="APP_ID"),
    log: list[Path] = _LOG,
    out_path: Path | None = _OUT,
) -> None:
    """Investigate one task attempt and the other attempts of its partition."""
    _focused("task", task_id, event_log, None, app_id, log or [], [], [], out_path)


@investigate_app.command("streaming")
def investigate_streaming(
    progress: Path = typer.Argument(..., exists=True, help="Progress JSON / JSON Lines.", metavar="PROGRESS"),
    event_log: Path | None = typer.Option(None, "--event-log", exists=True, metavar="PATH"),
    query_id: str | None = typer.Option(None, "--query-id", metavar="ID"),
    out_path: Path | None = _OUT,
) -> None:
    """Investigate Structured Streaming queries from progress records."""
    from ..forensics import StreamingInvestigator

    rep = _guard(
        lambda: StreamingInvestigator(config=_cfg()).investigate(query_id, progress=progress, event_log=event_log)
    )
    if out_path:
        rep.export(out_path)
    _emit(rep.to_dict(), lambda: (rep.show_bottlenecks(console=out), rep.show_failure_hypotheses(console=out)))


# ---------------------------------------------------------------------- analyze
@analyze_app.command("exception")
def analyze_exception(
    path: Path = typer.Argument(
        ..., exists=True, help="File with a stack trace ('-' for stdin is not supported).", metavar="PATH"
    ),
) -> None:
    """Parse, classify and fingerprint a stack trace."""
    from ..exception_intelligence import ExceptionAnalyzer
    from ..security.safe_io import read_text_limited

    res = ExceptionAnalyzer().analyze(text=_guard(lambda: read_text_limited(path, 64 * 1024 * 1024)))
    _emit(res.to_dict(), lambda: (res.show_cause_chain(console=out), res.show_recommendations(console=out)))


@analyze_app.command("memory")
def analyze_memory_cmd(
    event_log: Path = typer.Argument(..., exists=True, metavar="EVENT_LOG"), gc_log: list[Path] = _GC
) -> None:
    """Memory forensics: limits, peaks, spill and memory failures."""
    from ..forensics import MemoryForensics

    rep = _guard(lambda: MemoryForensics(_cfg()).analyze(event_log=event_log, gc_log=gc_log or None))
    _emit(rep.to_dict(), lambda: (rep.summary(console=out), rep.show_findings(console=out)))


@analyze_app.command("gc")
def analyze_gc(path: Path = typer.Argument(..., exists=True, metavar="PATH")) -> None:
    """Analyze a JVM GC log."""
    from ..analyzers.gc import analyze_gc_log
    from ..reporting.console import print_report
    from ..sources.gclog import GCLogParser

    a = analyze_gc_log(_guard(lambda: GCLogParser().parse_file(path)))
    _emit(a.to_dict(), lambda: print_report(a.to_dict(), console=out, title=f"GC log {path.name}"))


@analyze_app.command("shuffle")
def analyze_shuffle_cmd(event_log: Path = typer.Argument(..., exists=True, metavar="EVENT_LOG")) -> None:
    """Shuffle forensics: fetch failures, their origin, volumes and imbalance."""
    from ..analyzers.shuffle import analyze_shuffle
    from ..eventlogs import load_event_logs
    from ..reporting.console import print_report

    m = _guard(lambda: load_event_logs(event_log, _cfg()))[0]
    a = analyze_shuffle(m)
    _emit(a.to_dict(), lambda: print_report(a.to_dict(), console=out, title="Shuffle"))


# ---------------------------------------------------------------------- timeline / compare / correlate
@app.command("timeline")
def timeline_cmd(
    event_log: Path = typer.Argument(..., exists=True, metavar="EVENT_LOG"),
    log: list[Path] = _LOG,
    out_path: Path | None = typer.Option(None, "--out", help=".json .csv or .html", metavar="FILE"),
    limit: int = 60,
) -> None:
    """Reconstruct the execution timeline."""
    from ..forensics import _builder
    from ..timeline.engine import export_timeline

    inc = _guard(lambda: _builder(_cfg(), None, event_log=event_log, logs=log).run())
    if out_path:
        export_timeline(inc.timeline, out_path)
    _emit(json.loads(inc.timeline.model_dump_json()), lambda: inc.show_timeline(console=out, limit=limit))


@app.command("compare")
def compare_cmd(
    baseline: Path = typer.Argument(..., exists=True, metavar="BASELINE"),
    candidate: Path = typer.Argument(..., exists=True, metavar="CANDIDATE"),
    allow_different_workloads: bool = typer.Option(False, "--allow-different-workloads"),
) -> None:
    """Compare two runs (event logs, incident JSON, bundles or run summaries)."""
    from ..comparison import ExecutionComparator

    res = _guard(
        lambda: ExecutionComparator(_cfg()).compare(
            baseline, candidate, allow_different_workloads=allow_different_workloads
        )
    )
    _emit(res.to_dict(), lambda: res.show_significant_changes(console=out))


@app.command("correlate")
def correlate_cmd(
    sources: Path = typer.Option(
        ..., "--sources", exists=True, file_okay=False, help="Directory of evidence files.", metavar="DIR"
    ),
    window_s: float = typer.Option(60.0, "--window", metavar="SECONDS"),
) -> None:
    """Correlate evidence from a directory: event logs, *.log, gc*.log, platform *.json."""
    from ..correlation.engine import CorrelationEngine, estimate_clock_offsets
    from ..investigation.engine import ForensicInvestigation

    inv = ForensicInvestigation(_cfg())
    for f in sorted(sources.iterdir()):
        name = f.name.lower()
        if f.is_dir() and name.startswith("eventlog_v2_"):
            inv.add_event_log(f)
        elif "gc" in name and name.endswith((".log", ".txt")):
            inv.add_gc_log(f)
        elif name.endswith((".log", ".txt", ".out", ".err")) or "stderr" in name or "stdout" in name:
            inv.add_log(f)
        elif name.endswith(".json") and ("event" in name or "pod" in name or "yarn" in name or "cluster" in name):
            inv.add_platform_events(f)
        elif name.endswith((".gz", ".zstd", ".lz4", ".snappy", ".inprogress", ".jsonl")) or name.startswith(
            ("app-", "application_", "local-")
        ):
            inv.add_event_log(f)
    inc = _guard(inv.run)
    offs = estimate_clock_offsets(inv.inputs.model, inv.inputs.logs)
    res = CorrelationEngine(
        window_ms=int(window_s * 1000), skew_tolerance_ms=_cfg().clock_skew_tolerance_ms, clock_offsets=offs
    ).correlate(inc.evidence)
    data = {"incident": inc.id, "coverage": [c.model_dump() for c in inc.coverage], **res.to_dict()}

    def show() -> None:
        t = Table(title=f"{len(res.relationships)} relationships, {len(res.clusters)} clusters")
        for c in ("kind", "strength", "description", "limitations"):
            t.add_column(c)
        for r in sorted(res.relationships, key=lambda r: -r.strength)[:40]:
            t.add_row(r.kind, f"{r.strength:.2f}", r.description, "; ".join(r.limitations))
        out.print(t)

    _emit(data, show)


# ---------------------------------------------------------------------- evidence / bundles / report
def _load_incident(path: Path) -> Incident:
    if path.suffix == ".sparkforensics":
        from ..evidence.bundle import read_bundle

        inc: Incident = _guard(lambda: read_bundle(path, config=_cfg()).incident)
        return inc
    loaded: Incident = _guard(lambda: Incident.load(path))
    return loaded


@evidence_app.command("list")
def evidence_list(
    incident: Path = typer.Argument(..., exists=True, metavar="INCIDENT"),
    search: str | None = typer.Option(None, "--search", metavar="TEXT"),
    category: str | None = typer.Option(None, "--category", metavar="CATEGORY"),
    limit: int = 100,
) -> None:
    """List (and search) the evidence of an incident JSON or bundle."""
    from ..evidence.store import EvidenceStore

    inc = _load_incident(incident)
    store = EvidenceStore(inc.investigation_id)
    for e in inc.evidence:
        store.add(e)
    recs = store.filter(category=category, text=search)[:limit]
    view = inc.model_copy(update={"evidence": recs})
    _emit([json.loads(e.model_dump_json()) for e in recs], lambda: view.show_evidence(console=out, limit=limit))


@evidence_app.command("verify")
def evidence_verify(path: Path = typer.Argument(..., exists=True, metavar="PATH")) -> None:
    """Verify a bundle's file hashes and each evidence record's integrity hash."""
    from ..evidence.bundle import verify_bundle

    b = _guard(lambda: verify_bundle(path, config=_cfg()))
    _emit(
        b.summary(),
        lambda: out.print(
            ("[green]valid[/green]" if b.valid else "[red]INVALID[/red]")
            + f": {path}"
            + "".join(f"\n  - {p}" for p in b.problems)
            + "\nnote: hashes show the content is unchanged since writing; they do not authenticate its origin."
        ),
    )
    if not b.valid:
        raise typer.Exit(EXIT_INTEGRITY)


@bundle_app.command("export")
def bundle_export(
    incident: Path = typer.Argument(..., exists=True, metavar="INCIDENT"),
    out_path: Path | None = typer.Option(None, "--out", metavar="FILE"),
    no_strict_redaction: bool = typer.Option(
        False, "--no-strict-redaction", help="Keep host names and paths (secrets stay redacted)."
    ),
) -> None:
    """Write a portable investigation bundle from an incident JSON."""
    inc = _load_incident(incident)
    dest = out_path or incident.with_suffix(".sparkforensics")
    p = _guard(lambda: inc.export_bundle(dest, redact_sensitive=not no_strict_redaction))
    _emit({"bundle": str(p)}, f"wrote {p}")


@bundle_app.command("inspect")
def bundle_inspect(path: Path = typer.Argument(..., exists=True, metavar="PATH")) -> None:
    """Show what a bundle contains (and whether it verifies)."""
    from ..evidence.bundle import read_bundle
    from ..reporting.console import print_report

    b = _guard(lambda: read_bundle(path, config=_cfg()))
    _emit(b.summary(), lambda: print_report(b.summary(), console=out, title=f"Bundle {path.name}"))


@report_app.command("generate")
def report_generate(
    incident: Path = typer.Argument(..., exists=True, metavar="INCIDENT"),
    out_path: Path | None = typer.Option(None, "--out", metavar="FILE"),
    fmt: str | None = typer.Option(
        None, "--format", metavar="FORMAT", help="html, md, json, txt or csv (default: from --out, else html)."
    ),
) -> None:
    """Render a report from an incident JSON or bundle."""
    inc = _load_incident(incident)
    chosen = fmt or (out_path.suffix.lstrip(".") if out_path and out_path.suffix else "html")
    dest = out_path or incident.with_suffix(f".{chosen}")
    p = _guard(lambda: inc.export(dest, format=chosen))
    _emit({"report": str(p)}, f"wrote {p}")


# ---------------------------------------------------------------------- signatures / rules
@signatures_app.command("list")
def signatures_list() -> None:
    """List the built-in failure signature catalog."""
    from ..signatures import BUILTIN_SIGNATURES

    rows = [
        {"id": s.id, "title": s.title, "category": s.category, "kinds": s.kinds, "resolution": s.resolution}
        for s in BUILTIN_SIGNATURES
    ]

    def show() -> None:
        t = Table(title=f"{len(rows)} signatures")
        for c in ("id", "category", "title", "resolution"):
            t.add_column(c)
        for r in rows:
            t.add_row(str(r["id"]), str(r["category"]), str(r["title"]), str(r["resolution"]))
        out.print(t)

    _emit(rows, show)


@signatures_app.command("match")
def signatures_match(path: Path = typer.Argument(..., exists=True, metavar="PATH")) -> None:
    """Match a stack trace against the signature catalog."""
    from ..exception_intelligence import ExceptionAnalyzer
    from ..security.safe_io import read_text_limited
    from ..signatures import SignatureCatalog

    text = _guard(lambda: read_text_limited(path, 64 * 1024 * 1024))
    res = ExceptionAnalyzer().analyze(text=text)
    matches = SignatureCatalog().match([k.kind for k in res.kinds])
    _emit(
        {"fingerprint": res.fingerprint, "kinds": [k.kind for k in res.kinds], "matches": matches},
        lambda: out.print(
            f"fingerprint {res.fingerprint}; kinds {[k.kind for k in res.kinds]}\n"
            + (
                "\n".join(f"  {m['id']} {m['title']} ({m['score']:.0%}): {m['resolution']}" for m in matches)
                or "  no catalog match"
            )
        ),
    )


@rules_app.command("list")
def rules_list(
    group: str | None = typer.Option(None, "--group", metavar="GROUP"),
    category: str | None = typer.Option(None, "--category", metavar="CATEGORY"),
) -> None:
    """List diagnostic rules."""
    from ..rules.registry import default_registry

    rules = [
        r
        for r in default_registry()
        if (group is None or group in r.spec.groups) and (category is None or r.spec.category.value == category)
    ]
    rows = [
        {
            "id": r.id,
            "name": r.spec.name,
            "category": r.spec.category.value,
            "severity": r.spec.severity.value,
            "role": r.spec.role.value,
            "requires": sorted(r.spec.requires),
        }
        for r in rules
    ]

    def show() -> None:
        t = Table(title=f"{len(rows)} rules")
        for c in ("id", "category", "severity", "role", "name", "requires"):
            t.add_column(c)
        for r in rows:
            t.add_row(r["id"], r["category"], r["severity"], r["role"], r["name"], ",".join(r["requires"]))
        out.print(t)

    _emit(rows, show)


@rules_app.command("describe")
def rules_describe(rule_id: str = typer.Argument(..., metavar="RULE_ID")) -> None:
    """Show a rule's full metadata."""
    from ..reporting.console import print_report
    from ..rules.registry import default_registry

    r = default_registry().get(rule_id)
    if r is None:
        raise _fail(2, f"no rule {rule_id}")
    d = r.spec.describe()
    _emit(d, lambda: print_report(d, console=out, title=f"{r.id}: {r.spec.name}"))


@rules_app.command("kinds")
def rules_kinds(
    signals: bool = typer.Option(False, "--signals", help="List log signals instead of failure kinds."),
) -> None:
    """Names usable in policy rules: failure kinds (``when.exception_kind``) or log signals (``when.log_signal``)."""
    if signals:
        from ..sources.logs import SIGNALS

        rows = [{"id": s.id, "category": s.category, "description": s.description} for s in SIGNALS]
        cols: tuple[str, ...] = ("id", "category", "description")
        title = f"{len(rows)} log signals"
    else:
        from ..exception_intelligence.catalog import CATALOG

        rows = [
            {"id": k.id, "category": k.category.value, "severity": k.severity.value, "title": k.title} for k in CATALOG
        ]
        cols, title = ("id", "category", "severity", "title"), f"{len(rows)} failure kinds"

    def show() -> None:
        t = Table(title=title)
        for c in cols:
            t.add_column(c)
        for r in rows:
            t.add_row(*(str(r[c]) for c in cols))
        out.print(t)

    _emit(rows, show)


# ---------------------------------------------------------------------- incidents (knowledge base)
_KBP = typer.Option(Path("incidents.db"), "--kb", help="Knowledge base path.", metavar="DB")


def _kb(path: Path) -> Any:
    from ..knowledgebase import IncidentKnowledgeBase

    return _guard(lambda: IncidentKnowledgeBase(path))


def _kb_table(recs: list[Any], title: str) -> None:
    t = Table(title=title)
    for c in ("id", "created", "severity", "category", "resolution", "title", "score"):
        t.add_column(c)
    for r in recs:
        t.add_row(
            r.id,
            r.created_at[:19],
            r.severity,
            r.category,
            r.resolution_status,
            r.title[:70],
            f"{r.score:.2f}" if r.score else "",
        )
    out.print(t)


@incidents_app.command("list")
def incidents_list(
    kb: Path = _KBP, limit: int = 50, category: str | None = None, resolution: str | None = None
) -> None:
    """List incidents."""
    with _kb(kb) as k:
        recs = k.list_incidents(limit=limit, category=category, resolution=resolution)
    _emit([r.to_dict() for r in recs], lambda: _kb_table(recs, f"{len(recs)} incident(s)"))


@incidents_app.command("search")
def incidents_search(query: str = typer.Argument(..., metavar="QUERY"), kb: Path = _KBP, limit: int = 20) -> None:
    """Full-text search over incidents."""
    with _kb(kb) as k:
        recs = k.search(query, limit=limit)
    _emit([r.to_dict() for r in recs], lambda: _kb_table(recs, f"{len(recs)} match(es) for {query!r}"))


@incidents_app.command("add")
def incidents_add(incident: Path = typer.Argument(..., exists=True, metavar="INCIDENT"), kb: Path = _KBP) -> None:
    """Add an incident JSON or bundle to the knowledge base."""
    inc = _load_incident(incident)
    with _kb(kb) as k:
        k.add(inc)
        similar = k.find_similar(inc.failure_signature, tokens=inc.signature_tokens, exclude=inc.id)
    _emit(
        {"added": inc.id, "similar": [s.to_dict() for s in similar]},
        f"added {inc.id}; {len(similar)} similar incident(s)",
    )


@incidents_app.command("similar")
def incidents_similar(incident_id: str = typer.Argument(..., metavar="INCIDENT_ID"), kb: Path = _KBP) -> None:
    """Find incidents similar to a stored incident."""
    with _kb(kb) as k:
        rec = k.get(incident_id)
        if rec is None:
            raise _fail(EXIT_INPUT, f"no incident {incident_id}")
        toks = [r[0] for r in k.conn.execute("SELECT token FROM signature_tokens WHERE incident_id=?", (incident_id,))]
        recs = k.find_similar(rec.signature, tokens=toks, exclude=incident_id)
    _emit([r.to_dict() for r in recs], lambda: _kb_table(recs, f"similar to {incident_id}"))


@incidents_app.command("resolve")
def incidents_resolve(
    incident_id: str = typer.Argument(..., metavar="INCIDENT_ID"),
    status: str = typer.Option("resolved", "--status", metavar="STATUS"),
    root_cause: str | None = typer.Option(
        None, "--root-cause", help="Confirmed root cause (your words).", metavar="ROOT_CAUSE"
    ),
    kb: Path = _KBP,
) -> None:
    """Record resolution status and a human-confirmed root cause."""
    with _kb(kb) as k:
        _guard(lambda: k.set_resolution(incident_id, status, confirmed_root_cause=root_cause))
    _emit({"incident": incident_id, "status": status}, f"{incident_id}: {status}")


@incidents_app.command("annotate")
def incidents_annotate(
    incident_id: str = typer.Argument(..., metavar="INCIDENT_ID"),
    text: str = typer.Argument(..., metavar="TEXT"),
    author: str = "",
    kb: Path = _KBP,
) -> None:
    """Add a note to an incident."""
    with _kb(kb) as k:
        _guard(lambda: k.annotate(incident_id, text, author=author))
    _emit({"incident": incident_id}, "annotation added")


@incidents_app.command("recurring")
def incidents_recurring(kb: Path = _KBP, min_count: int = 2) -> None:
    """Signatures seen in several incidents."""
    with _kb(kb) as k:
        rows = k.recurring(min_count=min_count)
    _emit(
        rows,
        lambda: _lines(
            [f"{r['n']}x {r['signature']} {r['title']} ({r['first'][:10]} .. {r['last'][:10]})" for r in rows]
            or ["none"]
        ),
    )


@incidents_app.command("export")
def incidents_export(path: Path = typer.Argument(..., metavar="PATH"), kb: Path = _KBP) -> None:
    """Export the knowledge base to JSON Lines."""
    with _kb(kb) as k:
        n = k.export_jsonl(path)
    _emit({"exported": n, "path": str(path)}, f"exported {n} incident(s) to {path}")


@incidents_app.command("import")
def incidents_import(path: Path = typer.Argument(..., exists=True, metavar="PATH"), kb: Path = _KBP) -> None:
    """Import incidents from a JSON Lines export."""
    with _kb(kb) as k:
        n = _guard(lambda: k.import_jsonl(path))
    _emit({"imported": n}, f"imported {n} incident(s)")


@incidents_app.command("backup")
def incidents_backup(path: Path = typer.Argument(..., metavar="PATH"), kb: Path = _KBP) -> None:
    """Online backup of the knowledge base."""
    with _kb(kb) as k:
        k.backup(path)
    _emit({"backup": str(path)}, f"backup written to {path}")


@incidents_app.command("retention")
def incidents_retention(
    max_age_days: float = typer.Option(..., "--max-age-days", metavar="MAX_AGE_DAYS"),
    include_unresolved: bool = typer.Option(False, "--include-unresolved"),
    kb: Path = _KBP,
) -> None:
    """Delete old incidents (resolved ones only, unless --include-unresolved)."""
    with _kb(kb) as k:
        n = k.apply_retention(max_age_days=max_age_days, keep_unresolved=not include_unresolved)
    _emit({"deleted": n}, f"deleted {n} incident(s)")


# ---------------------------------------------------------------------- AI
@ai_app.command("ask")
def ai_ask(
    incident: Path = typer.Argument(..., exists=True, metavar="INCIDENT"),
    task: str = typer.Option("explain-hypotheses", "--task", metavar="TASK"),
    question: str | None = typer.Option(None, "--question", metavar="QUESTION"),
    send: bool = typer.Option(
        False, "--send", help="Confirm sending redacted incident data to the configured provider."
    ),
) -> None:
    """Ask the configured AI provider about an incident (needs ai.enabled and --send)."""
    from ..providers.assistant import TASKS, InvestigationAssistant

    if task not in TASKS:
        raise _fail(2, f"unknown task {task}; tasks: {', '.join(sorted(TASKS))}")
    inc = _load_incident(incident)
    note = _guard(lambda: InvestigationAssistant(_cfg()).ask(inc, task, authorized=send, question=question))
    _emit(
        note.model_dump(mode="json"),
        lambda: out.print(
            f"[italic]{note.disclaimer}[/italic] ({note.provider} {note.model})\n"
            + yaml.safe_dump(note.content, sort_keys=False)
        ),
    )


# ---------------------------------------------------------------------- dashboard / doctor / version / modes
@app.command("dashboard")
def dashboard_cmd(
    kb: Path = typer.Option(Path("incidents.db"), "--kb", metavar="DB"),
    incident: list[Path] = typer.Option(None, "--incident", metavar="INCIDENT"),
    host: str | None = typer.Option(None, "--host", metavar="HOST"),
    port: int | None = typer.Option(None, "--port", metavar="PORT"),
    token: str | None = typer.Option(None, "--token", envvar="SPARKFORENSICS_DASHBOARD_TOKEN", metavar="TOKEN"),
) -> None:
    """Start the local investigation dashboard (binds to 127.0.0.1 by default)."""
    from ..dashboard.app import run_dashboard

    cfg = _cfg()
    if host:
        cfg.dashboard.host = host
    if port:
        cfg.dashboard.port = port
    if token:
        cfg.dashboard.auth_token = token
    _guard(lambda: run_dashboard(cfg, kb_path=kb, incident_files=incident or []))


@app.command("doctor")
def doctor() -> None:
    """Check the installation: Python, optional packages, Java/PySpark, SQLite FTS5."""
    import importlib.util
    import platform
    import shutil
    import sqlite3

    checks: dict[str, Any] = {"python": platform.python_version(), "wisen-sparkforensics": __version__}
    for mod, extra in (
        ("pyspark", "spark"),
        ("fastapi", "dashboard"),
        ("uvicorn", "dashboard"),
        ("sklearn", "ml"),
        ("anthropic", "ai"),
        ("openai", "ai"),
        ("cramjam", "eventlogs"),
        ("zstandard", "core"),
        ("kubernetes", "kubernetes"),
        ("prometheus_client", "observability"),
        ("opentelemetry", "observability"),
        ("pandas", "dataframes"),
    ):
        checks[mod] = (
            "installed" if importlib.util.find_spec(mod) else f'missing (pip install "wisen-sparkforensics[{extra}]")'
        )
    checks["java"] = shutil.which("java") or "not on PATH (only needed for live/instrumented Spark work)"
    try:
        c = sqlite3.connect(":memory:")
        c.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        checks["sqlite_fts5"] = "available"
    except sqlite3.OperationalError:
        checks["sqlite_fts5"] = "unavailable (knowledge-base search falls back to LIKE)"
    from ..rules.registry import default_registry

    checks["rules"] = len(default_registry())
    _emit(checks, lambda: _lines([f"{k:24} {v}" for k, v in checks.items()]))


@app.command("version")
def version() -> None:
    """Print the version."""
    _emit({"version": __version__}, f"wisen-sparkforensics {__version__}")


@app.command("modes")
def modes() -> None:
    """Describe the four operating modes."""
    from ..core.modes import MODES

    data = {
        m.value: {
            "capabilities": list(i.capabilities),
            "permissions": i.permissions,
            "overhead": i.overhead,
            "data_scope": i.data_scope,
            "security": i.security,
            "limitations": i.limitations,
        }
        for m, i in MODES.items()
    }
    _emit(
        data,
        lambda: _lines(
            [
                k.upper()
                + "\n  "
                + "\n  ".join(f"{a}: {b if isinstance(b, str) else ', '.join(b)}" for a, b in v.items())
                for k, v in data.items()
            ]
        ),
    )


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:
        err.print("interrupted")
        sys.exit(130)
