"""Exception hierarchy. Every error raised on purpose by the package derives from
:class:`SparkForensicsError`, so callers can catch one type."""

from __future__ import annotations


class SparkForensicsError(Exception):
    """Base class for all wisen-sparkforensics errors."""


class ConfigurationError(SparkForensicsError):
    """Invalid settings, policy or YAML document."""


class OptionalDependencyError(SparkForensicsError, ImportError):
    """A feature needs an optional package that is not installed."""

    def __init__(self, feature: str, extra: str | None, package: str) -> None:
        hint = f'pip install "wisen-sparkforensics[{extra}]"' if extra else f"pip install {package}"
        super().__init__(f"{feature} needs the optional package {package!r}. Install it with: {hint}")
        self.feature = feature
        self.extra = extra
        self.package = package


class EvidenceSourceError(SparkForensicsError):
    """An evidence source could not be read (missing file, unreadable log, failed request)."""


class EventLogError(EvidenceSourceError):
    """An event log is missing, unreadable or in an unsupported format."""


class InputTooLargeError(SparkForensicsError):
    """An input exceeded a configured size, count or time budget."""


class UnsafeInputError(SparkForensicsError):
    """An input was rejected for safety (path traversal, compression bomb, unsafe archive member)."""


class IntegrityError(SparkForensicsError):
    """A bundle or evidence record failed integrity verification."""


class RuleError(SparkForensicsError):
    """A diagnostic rule is malformed or failed to load."""


class PluginError(SparkForensicsError):
    """A plugin failed to load or declared an incompatible API version."""


class AuthorizationRequiredError(SparkForensicsError):
    """An operation needs an operating mode or explicit authorization that was not granted."""


class InvestigationCancelledError(SparkForensicsError):
    """An investigation was cancelled; partial results remain available."""


class InvestigationTimeoutError(SparkForensicsError):
    """An investigation exceeded its time budget; partial results remain available."""


class ProviderError(SparkForensicsError):
    """An AI provider request failed or returned output that did not validate."""


class KnowledgeBaseError(SparkForensicsError):
    """The incident knowledge base could not be opened, migrated or queried."""


class NotificationError(SparkForensicsError):
    """An outbound notification could not be delivered or is not configured."""
