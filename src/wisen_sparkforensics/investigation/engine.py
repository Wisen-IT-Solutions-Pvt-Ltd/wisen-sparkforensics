"""The forensic investigation engine: collect evidence, run rules, analyze root causes, build the incident.

An investigation stays useful when sources are missing: every source is recorded in the
coverage table as collected, unavailable or failed, rules that lack evidence are reported as
not evaluated, and the incident status says whether the result is complete, partial or
inconclusive.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .._version import __version__
from ..classification.classifier import IncidentClassifier
from ..comparison.summary import RunSummary, summarize
from ..config import ForensicsConfig
from ..core.inputs import InvestigationInputs, UserException
from ..core.session import InvestigationSession
from ..correlation.engine import estimate_clock_offsets
from ..eventlogs import discover, parse_source
from ..eventlogs.index import TaskIndex
from ..evidence.collect import collect_from_model
from ..evidence.store import EvidenceStore
from ..exceptions import (
    InvestigationCancelledError,
    InvestigationTimeoutError,
    SparkForensicsError,
)
from ..models.common import FindingRole, HypothesisStatus, InvestigationStatus, Scope, Severity, SourceType
from ..models.execution import ExecutionModel
from ..models.findings import CoverageItem, Limitation
from ..models.incident import Incident
from ..remediation.engine import RemediationEngine
from ..rootcause.engine import RootCauseConfig, RootCauseEngine, is_inconclusive
from ..rules.context import RuleContext
from ..rules.engine import RuleEngine
from ..rules.policy import Policy, load_policy, policy_from_dict
from ..rules.registry import RuleRegistry, default_registry
from ..security.redaction import Redactor
from ..signatures.engine import SignatureCatalog, incident_signature
from ..sources.gclog import GCLogParser
from ..sources.logs import LogParser, role_from_name
from ..sources.platform import PlatformEvidence
from ..sources.streaming import load_progress
from ..timeline.engine import build_timeline
from ..utils.ids import incident_id_for
from ..utils.logging import get_logger

log = get_logger("investigation")


class ForensicInvestigation:
    """Builder for one investigation. Add sources, then call :meth:`run`."""

    def __init__(
        self,
        config: ForensicsConfig | None = None,
        *,
        registry: RuleRegistry | None = None,
        policy: Policy | None = None,
        session: InvestigationSession | None = None,
        knowledge_base: Any = None,
        strict: bool = False,
    ) -> None:
        self.config = config or ForensicsConfig()
        self.redactor = Redactor.from_settings(self.config.redaction)
        self.registry = registry or default_registry()
        pol = policy or Policy()
        for p in self.config.policy_files:
            pol.merge(load_policy(p, environment=self.config.environment))
        pol.suppress |= set(self.config.suppressed_rules)
        self.policy = pol
        self.session = session or InvestigationSession(
            mode=self.config.mode, timeout_s=self.config.limits.investigation_timeout_s
        )
        self.inputs = InvestigationInputs(platform=PlatformEvidence(self.redactor))
        self.coverage: list[CoverageItem] = []
        self.limitations: list[Limitation] = []
        self.kb = knowledge_base
        self.strict = strict
        self._models: list[ExecutionModel] = []
        self.plugins: Any = None
        self.extra_kinds: list[Any] = []
        if self.config.load_plugins:
            from ..plugins.manager import PluginManager

            self.plugins = PluginManager()
            reg = self.plugins.load()
            for r in reg.rules:
                self.registry.add(r, replace=True)
            self.extra_kinds = list(reg.failure_kinds)
            for st in self.plugins.status.values():
                self._record(
                    f"plugin:{st.name}",
                    "collected" if st.state == "loaded" else st.state,
                    st.error or ", ".join(st.capabilities),
                )

    # ------------------------------------------------------------------ sources
    def _record(self, source: str, status: str, detail: str = "", records: int = 0) -> None:
        self.coverage.append(CoverageItem(source=source, status=status, detail=detail[:500], records=records))

    def _guard(self, source: str, fn: Any) -> Any:
        try:
            return fn()
        except SparkForensicsError as exc:
            if self.strict:
                raise
            self._record(source, "failed", str(exc))
            log.warning("source %s failed: %s", source, exc)
            return None
        except OSError as exc:
            if self.strict:
                raise
            self._record(source, "failed", f"{type(exc).__name__}: {exc}")
            return None
        except Exception as exc:
            if self.strict:
                raise
            self._record(source, "failed", f"unexpected {type(exc).__name__}: {str(exc)[:300]}")
            log.warning("source %s failed unexpectedly", source, exc_info=True)
            return None

    def add_event_log(
        self,
        path: str | Path,
        *,
        app_id: str | None = None,
        focus_task_ids: set[int] | None = None,
        task_index: str | Path | None = None,
    ) -> ForensicInvestigation:
        def go() -> None:
            sources = discover(path)
            if app_id:
                sources = [s for s in sources if app_id in s.name] or sources
            if len(sources) > 1:
                self.limitations.append(
                    Limitation(
                        code="multiple-applications",
                        message=f"{len(sources)} applications found at {path}; investigating {sources[0].name}",
                        impact="pass --app-id to choose another",
                    )
                )
            src = sources[0]
            idx = TaskIndex(task_index, max_bytes=self.config.limits.max_storage_bytes) if task_index else None
            model = parse_source(
                src, self.config, redactor=self.redactor, focus_task_ids=frozenset(focus_task_ids or ()), task_index=idx
            )
            if idx is not None:
                idx.close()
            self.add_model(model, label=f"event log {src.name}", source_type=SourceType.EVENT_LOG)

        self._guard(f"event-log:{path}", go)
        return self

    def add_model(
        self, model: ExecutionModel, *, label: str = "model", source_type: SourceType = SourceType.EVENT_LOG
    ) -> ForensicInvestigation:
        self._models.append(model)
        if len(self._models) == 1:
            self.inputs.model = model
        self.inputs.has_event_source = True
        d = model.diagnostics
        detail = f"{d.events_parsed} events, {len(model.stages)} stage attempts, {len(model.task_failures)} failed/killed attempts kept"
        self._record(f"{source_type.value}:{label}", "collected", detail, d.events_parsed or len(model.stages))
        if d.limit_reached:
            self.limitations.append(
                Limitation(code="limit-reached", message=d.limit_reached, impact="later evidence was not read")
            )
        if d.in_progress and not model.app.ended:
            self.limitations.append(
                Limitation(
                    code="incomplete-log",
                    message="the event log has no ApplicationEnd event",
                    impact="events after the last record are unknown; driver evidence may be missing",
                )
            )
        return self

    def add_rest(
        self, base_url: str, app_id: str, *, attempt: str | None = None, transport: Any = None
    ) -> ForensicInvestigation:
        from ..sources.rest import SparkRestClient, model_from_rest

        def go() -> None:
            client = SparkRestClient(base_url, transport=transport)
            try:
                model = model_from_rest(client, app_id, attempt=attempt, redactor=self.redactor)
            finally:
                client.close()
            self.add_model(model, label=f"{base_url} {app_id}", source_type=SourceType.REST_API)
            self.limitations.append(
                Limitation(
                    code="rest-aggregates",
                    message="the REST API exposes aggregates, not every listener event",
                    impact="task end reasons beyond the failed-task sample and some peaks may be missing",
                )
            )

        self._guard(f"rest-api:{base_url}", go)
        return self

    def add_log(self, path: str | Path, *, role: str | None = None) -> ForensicInvestigation:
        def go() -> None:
            parser = LogParser(
                redactor=self.redactor,
                max_records=self.config.limits.max_log_records,
                max_bytes=self.config.limits.max_log_bytes,
            )
            srcs = parser.parse_file(path, role=role)
            self.inputs.logs.extend(srcs)
            n = sum(len(s.records) for s in srcs)
            self._record(
                f"log:{Path(path).name}",
                "collected",
                f"{sum(s.lines for s in srcs)} lines, {n} records kept, roles "
                + ", ".join(sorted({s.role for s in srcs})),
                n,
            )
            if any(s.limit_reached for s in srcs):
                self.limitations.append(
                    Limitation(code="log-limit", message=f"{Path(path).name}: record or size limit reached")
                )

        self._guard(f"log:{path}", go)
        return self

    def add_log_text(self, text: str, *, name: str = "log", role: str | None = None) -> ForensicInvestigation:
        parser = LogParser(redactor=self.redactor, max_records=self.config.limits.max_log_records)
        srcs = parser.parse_text(text, name=name, role=role)
        self.inputs.logs.extend(srcs)
        self._record(f"log:{name}", "collected", f"{sum(len(s.records) for s in srcs)} records kept")
        return self

    def add_gc_log(self, path: str | Path, *, role: str | None = None) -> ForensicInvestigation:
        def go() -> None:
            g = GCLogParser().parse_file(path)
            self.inputs.gc_logs.append(g)
            self.inputs.gc_log_roles[g.name] = role or role_from_name(g.name)
            self._record(
                f"gc-log:{g.name}",
                "collected",
                f"{g.format} format, collector {g.collector}, {g.events} events, {g.unmatched_lines} unmatched lines",
                g.events,
            )
            if not g.events:
                self.limitations.append(
                    Limitation(
                        code="gc-unrecognised",
                        message=f"{g.name}: no GC events recognised",
                        impact="unsupported format or GC logging not enabled",
                    )
                )

        self._guard(f"gc-log:{path}", go)
        return self

    def add_platform_events(self, path: str | Path) -> ForensicInvestigation:
        def go() -> None:
            before = len(self.inputs.platform.events)
            kind = self.inputs.platform.load(path)
            self._record(
                f"platform:{Path(path).name}", "collected", f"{kind}", len(self.inputs.platform.events) - before
            )

        self._guard(f"platform:{path}", go)
        return self

    def add_streaming_progress(self, path: str | Path) -> ForensicInvestigation:
        def go() -> None:
            qs = load_progress(path, redactor=self.redactor)
            existing = {q.query_id: q for q in self.inputs.model.streaming}
            for q in qs:
                if q.query_id in existing:
                    existing[q.query_id].progress.extend(q.progress)
                    existing[q.query_id].exception = existing[q.query_id].exception or q.exception
                else:
                    self.inputs.model.streaming.append(q)
            if "streaming-progress" not in self.inputs.model.capabilities:
                self.inputs.model.capabilities.append("streaming-progress")
            self._record(
                f"streaming-progress:{Path(path).name}",
                "collected",
                f"{len(qs)} query(ies), {sum(len(q.progress) for q in qs)} progress record(s)",
                sum(len(q.progress) for q in qs),
            )

        self._guard(f"streaming-progress:{path}", go)
        return self

    def add_stack_trace(self, text: str, *, source: str = "user", scope: str = "driver") -> ForensicInvestigation:
        self.inputs.user_exceptions.append(UserException(self.redactor.redact_text(text), source=source, scope=scope))
        self._record(f"stack-trace:{source}", "collected", f"{len(text)} characters", 1)
        return self

    def set_baseline(self, baseline: RunSummary | ExecutionModel | str | Path) -> ForensicInvestigation:
        def go() -> None:
            if isinstance(baseline, RunSummary):
                self.inputs.baseline = baseline
            elif isinstance(baseline, ExecutionModel):
                self.inputs.baseline_model = baseline
                self.inputs.baseline = summarize(baseline, label="baseline")
            else:
                from ..comparison.comparator import load_run

                summary, model = load_run(baseline, self.config, redactor=self.redactor)
                self.inputs.baseline, self.inputs.baseline_model = summary, model
            self._record(
                "baseline",
                "collected",
                self.inputs.baseline.application_id or "baseline" if self.inputs.baseline else "",
            )

        self._guard("baseline", go)
        return self

    def add_history(self, summaries: list[RunSummary]) -> ForensicInvestigation:
        self.inputs.history.extend(summaries)
        self._record("history", "collected", f"{len(summaries)} earlier run(s)", len(summaries))
        return self

    def add_environment_snapshot(self, role: str, snapshot: dict[str, Any]) -> ForensicInvestigation:
        self.inputs.env_snapshots[role] = self.redactor.redact_any(snapshot)
        self._record(f"environment:{role}", "collected", f"{len(snapshot.get('packages') or {})} packages")
        return self

    def add_contract_result(self, result: dict[str, Any]) -> ForensicInvestigation:
        self.inputs.contract_results.append(result)
        self._record(
            f"contract:{result.get('dataset')}", "collected", f"{len(result.get('violations') or [])} violation(s)"
        )
        return self

    def add_schema_diff(self, dataset: str, diff: dict[str, Any]) -> ForensicInvestigation:
        self.inputs.schema_diffs.append({"dataset": dataset, "diff": diff})
        return self

    def add_key_profile(self, profile: dict[str, Any]) -> ForensicInvestigation:
        self.inputs.profiles.append(self.redactor.redact_any(profile))
        return self

    def add_trace(self, trace: Any) -> ForensicInvestigation:
        self.inputs.trace = trace
        self._record("transformation-trace", "collected", f"{len(getattr(trace, 'nodes', []))} transformation(s)")
        return self

    def add_optimizer_findings(self, path: str | Path) -> ForensicInvestigation:
        from ..integrations.sparkoptimizer import load_optimizer_report

        def go() -> None:
            items = load_optimizer_report(path)
            self.inputs.optimizer_findings.extend(items)
            self._record(f"sparkoptimizer:{Path(path).name}", "collected", f"{len(items)} finding(s)", len(items))

        self._guard(f"sparkoptimizer:{path}", go)
        return self

    # ------------------------------------------------------------------ run
    def run(self, *, scope: Scope = Scope.APPLICATION, target: str | None = None, title: str | None = None) -> Incident:
        s = self.session
        s.scope, s.target = scope, target
        model = self.inputs.model
        app = model.app
        inc = Incident(
            id=incident_id_for(app.app_id, app.attempt_id, scope.value, target),
            investigation_id=s.id,
            mode=self.config.mode,
            scope=scope,
            scope_target=target,
            application_id=app.app_id,
            application_name=app.app_name,
            spark_version=app.spark_version,
            tool_version=__version__,
            redacted=self.redactor.enabled,
        )
        store = EvidenceStore(s.id, max_records=self.config.limits.max_evidence, redactor=self.redactor)
        status = InvestigationStatus.COMPLETE
        try:
            s.check()
            collect_from_model(model, store)
            for g in self.inputs.gc_logs:
                store.record(
                    SourceType.GC_LOG,
                    g.name,
                    "gc-summary",
                    f"GC log {g.name}: {g.collector}, {g.pauses} pauses, "
                    f"{g.full_gcs} full GCs, {g.total_pause_ms / 1000:.1f} s paused.",
                    key=f"gc-summary:{g.name}",
                    time_ms=g.first_ms,
                    clock=f"host:{self.inputs.gc_log_roles.get(g.name, 'unknown')}",
                )
            for o in self.inputs.optimizer_findings[:200]:
                store.record(
                    SourceType.SPARKOPTIMIZER,
                    "wisen-sparkoptimizer",
                    "optimizer-finding",
                    str(o.get("title", ""))[:300],
                    key=str(o.get("id", o.get("title"))),
                    attributes=o,
                )
            s.checkpoint("evidence", records=len(store))
            s.check()
            ctx = RuleContext(
                self.inputs, store, self.config, params=self.config.rule_params, extra_kinds=self.extra_kinds
            )
            engine = RuleEngine(self.registry, self.policy, environment=self.config.environment)
            findings, traces = engine.run(ctx)
            inc.findings = sorted(findings, key=lambda f: (-f.severity.rank, -f.confidence, f.rule_id))
            inc.rule_trace = traces
            s.checkpoint("rules", fired=sum(1 for t in traces if t.status == "fired"))
            s.check()
            hyps = RootCauseEngine(RootCauseConfig(skew_tolerance_ms=self.config.clock_skew_tolerance_ms)).analyze(
                inc.findings, store
            )
            inc.hypotheses = hyps
            inc.recommendations = RemediationEngine(self.registry).recommend(hyps, inc.findings)
            sig = incident_signature(hyps, ctx.exceptions)
            inc.failure_signature = sig.signature
            inc.signature_tokens = sig.tokens
            kinds = sorted(ctx.exceptions.kinds_present())
            inc.signature_matches = SignatureCatalog().match(kinds, [h.key for h in hyps])[:5]
            recurrence: dict[str, Any] = {}
            if self.kb is not None and sig.tokens:
                try:
                    similar = self.kb.find_similar(sig.signature, tokens=sig.tokens, limit=5, exclude=inc.id)
                    inc.similar_incidents = [m.to_dict() for m in similar]
                    recurrence = {"similar": len(similar), "exact": sum(1 for m in similar if m.score >= 0.999)}
                except SparkForensicsError as exc:
                    self.limitations.append(Limitation(code="kb-unavailable", message=str(exc)))
            inc.classification = IncidentClassifier(self.config.custom_categories).classify(
                model, hyps, inc.findings, recurrence=recurrence
            )
            s.checkpoint("classify")
            offsets = estimate_clock_offsets(model, self.inputs.logs)
            inc.timeline = build_timeline(
                model,
                store.all(),
                keys=store.keys,
                clock_offsets_ms={k: v.offset_ms for k, v in offsets.items()},
                max_events=self.config.limits.max_timeline_events,
            )
            if self.inputs.baseline is not None:
                from ..comparison.comparator import ExecutionComparator

                cmp = ExecutionComparator().compare_summaries(self.inputs.baseline, summarize(model, label="candidate"))
                inc.comparisons.append(cmp.to_dict())
            inc.environment_summary = _environment_summary(model)
            failure = ctx.failure_observed or bool(ctx.executors.unexpected())
            if (
                s.deadline_reached()
                or any(c.status == "failed" for c in self.coverage)
                or model.diagnostics.limit_reached
            ):
                status = InvestigationStatus.PARTIAL
            if is_inconclusive(hyps):
                status = (
                    InvestigationStatus.INCONCLUSIVE
                    if failure or self.inputs.user_exceptions
                    else (
                        InvestigationStatus.NO_INCIDENT
                        if not any(
                            f.role is FindingRole.CAUSE and f.severity.rank >= Severity.MEDIUM.rank
                            for f in inc.findings
                        )
                        else InvestigationStatus.INCONCLUSIVE
                    )
                )
            if (
                not self.inputs.has_event_source
                and not self.inputs.user_exceptions
                and not self.inputs.logs
                and not self.inputs.platform.events
                and not self.inputs.gc_logs
                and not model.streaming
            ):
                status = InvestigationStatus.FAILED
                self.limitations.append(Limitation(code="no-evidence", message="no evidence source could be read"))
            if status is InvestigationStatus.NO_INCIDENT:
                inc.classification.primary = "none"
                inc.classification.primary_label = "No failure observed"
        except (InvestigationCancelledError, InvestigationTimeoutError) as exc:
            status = (
                InvestigationStatus.CANCELLED
                if isinstance(exc, InvestigationCancelledError)
                else InvestigationStatus.PARTIAL
            )
            self.limitations.append(
                Limitation(
                    code="stopped", message=str(exc), impact="results cover the stages completed before stopping"
                )
            )
        inc.status = status
        inc.evidence = store.all()
        inc.coverage = self.coverage
        inc.limitations = self.limitations + [
            Limitation(code=f.rule_id, message=f.summary, impact=f.title)
            for f in inc.findings
            if f.role is FindingRole.LIMITATION
        ]
        skipped = [t for t in inc.rule_trace if t.status == "skipped" and t.reason.startswith("missing evidence")]
        if skipped:
            missing = sorted({part.strip() for t in skipped for part in t.reason.split(":", 1)[1].split(",")})
            inc.limitations.append(
                Limitation(
                    code="rules-not-evaluated",
                    message=f"{len(skipped)} rule(s) not evaluated for lack of: " + ", ".join(missing),
                    impact="add those sources to evaluate them",
                )
            )
        if store.dropped:
            inc.limitations.append(
                Limitation(
                    code="evidence-limit", message=f"{store.dropped} evidence record(s) beyond limits.max_evidence"
                )
            )
        inc.execution = model if self.config.keep_execution_model else None
        inc.title = title or _title(inc)
        inc.completed_at = datetime.now(timezone.utc)
        s.checkpoint("report", status=status.value)
        return inc


def _title(inc: Incident) -> str:
    top = inc.top_hypothesis
    name = inc.application_name or inc.application_id or "application"
    if inc.status is InvestigationStatus.NO_INCIDENT:
        return f"{name}: no failure observed"
    if top is None:
        return f"{name}: inconclusive investigation"
    return f"{name}: {top.title} ({top.status.value})"


def _environment_summary(model: ExecutionModel) -> dict[str, Any]:
    props = model.environment.spark_properties
    keys = (
        "spark.master",
        "spark.submit.deployMode",
        "spark.executor.memory",
        "spark.executor.cores",
        "spark.executor.instances",
        "spark.driver.memory",
        "spark.dynamicAllocation.enabled",
        "spark.sql.adaptive.enabled",
        "spark.sql.shuffle.partitions",
        "spark.serializer",
        "spark.sql.ansi.enabled",
    )
    return {
        "spark_version": model.app.spark_version,
        "java": model.environment.java_version,
        "scala": model.environment.jvm.get("Scala Version"),
        "master": model.app.master,
        "executors": len(model.worker_executors),
        "settings": {k: props[k] for k in keys if k in props},
        "python": model.environment.python,
        "capabilities": model.capabilities,
    }


def investigate_policy_dict(doc: dict[str, Any]) -> Policy:
    return policy_from_dict(doc)


__all__ = ["ForensicInvestigation", "HypothesisStatus", "investigate_policy_dict"]
