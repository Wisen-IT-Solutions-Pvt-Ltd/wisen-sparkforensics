"""Plugin architecture (entry points; plugins are trusted local code, not sandboxed)."""

from .manager import CAPABILITIES, GROUP, PLUGIN_API_VERSION, RULES_GROUP, PluginManager, PluginRegistry, PluginStatus

__all__ = [
    "CAPABILITIES",
    "GROUP",
    "PLUGIN_API_VERSION",
    "RULES_GROUP",
    "PluginManager",
    "PluginRegistry",
    "PluginStatus",
]
