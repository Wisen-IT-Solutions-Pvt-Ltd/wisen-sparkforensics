"""Plugin discovery and lifecycle through Python entry points.

Installed plugins are ordinary Python code running with the same permissions as your process;
they are **not sandboxed**. Nothing is loaded unless you ask (``ForensicsConfig.load_plugins`` or
``PluginManager.load()``), and plugins are never downloaded or installed automatically.

A plugin entry point (group ``wisen_sparkforensics.plugins``) resolves to an object with::

    name = "acme-forensics"
    api_version = "1"                       # must match PLUGIN_API_VERSION's major
    capabilities = ["rules", "exporters"]   # what it registers
    def register(registry): ...            # called once with a PluginRegistry
    def configure(options): ...            # optional
    def close(): ...                       # optional

For convenience, the ``wisen_sparkforensics.rules`` group may point directly at a ``Rule`` or a
list of rules.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from importlib.metadata import EntryPoint, entry_points
from typing import Any

from ..exception_intelligence.catalog import FailureKind
from ..exceptions import PluginError
from ..rules.base import Rule
from ..signatures.engine import SignatureDefinition
from ..utils.logging import get_logger

log = get_logger("plugins")

PLUGIN_API_VERSION = "1.0"
GROUP = "wisen_sparkforensics.plugins"
RULES_GROUP = "wisen_sparkforensics.rules"
CAPABILITIES = frozenset(
    {
        "rules",
        "eventlog-parsers",
        "log-adapters",
        "exception-classifiers",
        "infrastructure",
        "metrics-collectors",
        "evidence-processors",
        "ranking",
        "signatures",
        "anomaly-detectors",
        "exporters",
        "notifiers",
        "persistence",
        "ai-providers",
    }
)


@dataclass
class PluginRegistry:
    rules: list[Rule] = field(default_factory=list)
    failure_kinds: list[FailureKind] = field(default_factory=list)
    signatures: list[SignatureDefinition] = field(default_factory=list)
    eventlog_parsers: dict[str, Callable[..., Any]] = field(default_factory=dict)
    log_adapters: dict[str, Callable[..., Any]] = field(default_factory=dict)
    infrastructure: dict[str, Callable[..., Any]] = field(default_factory=dict)
    metrics_collectors: dict[str, Callable[..., Any]] = field(default_factory=dict)
    evidence_processors: list[Callable[..., Any]] = field(default_factory=list)
    ranking: dict[str, Callable[..., Any]] = field(default_factory=dict)
    anomaly_detectors: dict[str, Callable[..., Any]] = field(default_factory=dict)
    exporters: dict[str, Callable[..., Any]] = field(default_factory=dict)
    notifiers: dict[str, Callable[..., Any]] = field(default_factory=dict)
    persistence: dict[str, Callable[..., Any]] = field(default_factory=dict)
    ai_providers: dict[str, Callable[..., Any]] = field(default_factory=dict)

    def add_failure_kind(self, kind: FailureKind) -> None:
        if not isinstance(kind, FailureKind):
            raise PluginError(f"not a FailureKind: {kind!r}")
        self.failure_kinds.append(kind)

    def add_signature(self, signature: SignatureDefinition) -> None:
        if not isinstance(signature, SignatureDefinition):
            raise PluginError(f"not a SignatureDefinition: {signature!r}")
        self.signatures.append(signature)

    def add_rule(self, rule: Rule) -> None:
        if not isinstance(rule, Rule):
            raise PluginError(f"not a Rule: {rule!r}")
        self.rules.append(
            Rule(spec=rule.spec, check=rule.check, origin=rule.origin if rule.origin != "builtin" else "plugin")
        )


@dataclass
class PluginStatus:
    name: str
    entry_point: str
    state: str  # discovered, loaded, failed, incompatible, skipped, closed
    version: str | None = None
    capabilities: list[str] = field(default_factory=list)
    error: str | None = None


def _compatible(api: str | None) -> bool:
    if api is None:
        return False
    return str(api).split(".")[0] == PLUGIN_API_VERSION.split(".")[0]


class PluginManager:
    def __init__(self, *, entry_point_source: Callable[[str], Iterable[EntryPoint]] | None = None) -> None:
        self._eps = entry_point_source or (lambda g: entry_points(group=g))
        self.registry = PluginRegistry()
        self.status: dict[str, PluginStatus] = {}
        self._objects: dict[str, Any] = {}

    def discover(self) -> list[PluginStatus]:
        """List plugins without importing them."""
        out = []
        for group in (GROUP, RULES_GROUP):
            for ep in self._eps(group):
                st = PluginStatus(ep.name, f"{group}:{ep.value}", "discovered")
                self.status.setdefault(f"{group}:{ep.name}", st)
                out.append(st)
        return out

    def load(
        self, *, allow: Iterable[str] | None = None, options: dict[str, dict[str, Any]] | None = None
    ) -> PluginRegistry:
        """Import and register plugins. A failing plugin is isolated and reported, never fatal."""
        allowed = set(allow) if allow is not None else None
        for group in (GROUP, RULES_GROUP):
            for ep in self._eps(group):
                key = f"{group}:{ep.name}"
                st = self.status.setdefault(key, PluginStatus(ep.name, f"{group}:{ep.value}", "discovered"))
                if allowed is not None and ep.name not in allowed:
                    st.state = "skipped"
                    continue
                try:
                    obj = ep.load()
                except Exception as exc:  # noqa: BLE001 - plugin import errors are isolated by design
                    st.state, st.error = "failed", f"import failed: {type(exc).__name__}: {exc}"
                    log.warning("plugin %s failed to import: %s", ep.name, exc)
                    continue
                try:
                    if group == RULES_GROUP:
                        rules = obj() if callable(obj) and not isinstance(obj, Rule) else obj
                        for r in rules if isinstance(rules, list | tuple) else [rules]:
                            self.registry.add_rule(r)
                        st.state, st.capabilities = "loaded", ["rules"]
                        continue
                    api = getattr(obj, "api_version", None)
                    if not _compatible(api):
                        st.state, st.error = "incompatible", f"plugin API {api!r}, host {PLUGIN_API_VERSION}"
                        continue
                    caps = list(getattr(obj, "capabilities", []))
                    unknown = set(caps) - CAPABILITIES
                    if unknown:
                        st.state, st.error = "incompatible", f"unknown capabilities {sorted(unknown)}"
                        continue
                    if options and ep.name in options and hasattr(obj, "configure"):
                        obj.configure(options[ep.name])
                    obj.register(self.registry)
                    st.state, st.capabilities, st.version = "loaded", caps, getattr(obj, "version", None)
                    self._objects[key] = obj
                except Exception as exc:  # noqa: BLE001 - registration errors are isolated by design
                    st.state, st.error = "failed", f"registration failed: {type(exc).__name__}: {exc}"
                    log.warning("plugin %s failed to register: %s", ep.name, exc)
        return self.registry

    def close(self) -> None:
        for key, obj in self._objects.items():
            close = getattr(obj, "close", None)
            if callable(close):
                try:
                    close()
                except Exception as exc:  # noqa: BLE001 - shutdown must continue for other plugins
                    log.warning("plugin %s close failed: %s", key, exc)
            self.status[key].state = "closed"
