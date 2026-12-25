"""A plugin adds rules and failure kinds. Installed plugins register under the entry-point group
``wisen_sparkforensics.plugins``; this example hands one to the manager in-process instead.

Plugins run with your permissions (they are not sandboxed): install only plugins you trust.
"""

from importlib.metadata import EntryPoint

from wisen_sparkforensics import rule
from wisen_sparkforensics.exception_intelligence.catalog import FailureKind
from wisen_sparkforensics.models.common import Category, Severity
from wisen_sparkforensics.plugins import GROUP, PLUGIN_API_VERSION, PluginManager


class QuotaPlugin:
    name = "acme-quota"
    api_version = PLUGIN_API_VERSION

    def register(self, registry):  # type: ignore[no-untyped-def]
        registry.add_failure_kind(
            FailureKind(
                "acme-quota",
                "ACME gateway quota exhausted",
                Category.INFRASTRUCTURE,
                Severity.HIGH,
                exception_classes=("com.acme.QuotaGatewayError",),
                remediation="Request more quota or slow the job down.",
            )
        )

        @rule(
            "ACME001",
            "ACME quota exhausted",
            category=Category.INFRASTRUCTURE,
            severity=Severity.HIGH,
            confidence=0.8,
            description="Tasks failed on the ACME quota gateway.",
            requires=["exceptions"],
            hypothesis="acme-quota",
        )
        def quota(ctx):  # type: ignore[no-untyped-def]
            for g in ctx.exceptions.with_kind("acme-quota"):
                yield ctx.finding("application", f"{g.count} quota failures", evidence=ctx.group_evidence(g, 3))

        registry.add_rule(quota)


class InProcessEntryPoint(EntryPoint):
    def load(self):  # type: ignore[no-untyped-def]
        return QuotaPlugin()


manager = PluginManager(
    entry_point_source=lambda group: [InProcessEntryPoint("acme", "acme:QuotaPlugin", group)] if group == GROUP else []
)
registry = manager.load()
print({key: status.state for key, status in manager.status.items()})
print("rules:", [r.id for r in registry.rules], "| failure kinds:", [k.id for k in registry.failure_kinds])
manager.close()
