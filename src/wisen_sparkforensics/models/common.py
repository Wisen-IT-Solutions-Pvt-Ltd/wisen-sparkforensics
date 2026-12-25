"""Shared enumerations and small value types."""

from __future__ import annotations

from enum import Enum

SCHEMA_VERSION = "1.0"
"""Version of the JSON interchange schemas (incident, evidence, bundle manifest, run summary)."""


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def max(cls, *values: Severity) -> Severity:
        return max(values, key=lambda s: s.rank) if values else cls.INFO


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Category(str, Enum):
    """Built-in incident categories (organizations can add their own, see classification)."""

    MEMORY = "memory"
    EXECUTOR = "executor"
    DRIVER = "driver"
    INFRASTRUCTURE = "infrastructure"
    NETWORK = "network"
    SHUFFLE = "shuffle"
    DATA_SKEW = "data-skew"
    DATA_QUALITY = "data-quality"
    SERIALIZATION = "serialization"
    DEPENDENCY = "dependency"
    CONFIGURATION = "configuration"
    SQL = "sql"
    STREAMING = "streaming"
    STORAGE = "storage"
    PERMISSION = "permission"
    PERFORMANCE = "performance"
    APPLICATION_CODE = "application-code"
    UNKNOWN = "unknown"


CATEGORY_LABELS = {
    Category.MEMORY: "Memory failure",
    Category.EXECUTOR: "Executor failure",
    Category.DRIVER: "Driver failure",
    Category.INFRASTRUCTURE: "Infrastructure failure",
    Category.NETWORK: "Network failure",
    Category.SHUFFLE: "Shuffle failure",
    Category.DATA_SKEW: "Data skew",
    Category.DATA_QUALITY: "Data quality failure",
    Category.SERIALIZATION: "Serialization failure",
    Category.DEPENDENCY: "Dependency failure",
    Category.CONFIGURATION: "Configuration failure",
    Category.SQL: "SQL failure",
    Category.STREAMING: "Streaming failure",
    Category.STORAGE: "Storage failure",
    Category.PERMISSION: "Permission failure",
    Category.PERFORMANCE: "Performance degradation",
    Category.APPLICATION_CODE: "Application code failure",
    Category.UNKNOWN: "Unknown failure",
}


class FindingRole(str, Enum):
    """How a diagnostic finding relates to an incident."""

    CAUSE = "cause"  # evidence for a root-cause hypothesis
    CONTRIBUTING = "contributing"  # made the failure more likely or worse, did not cause it alone
    SYMPTOM = "symptom"  # a consequence that is not itself a cause
    CONTRADICTS = "contradicts"  # evidence against hypotheses (expected removal, user cancellation...)
    OBSERVATION = "observation"  # relevant context, no causal claim
    LIMITATION = "limitation"  # a gap in the evidence


class HypothesisStatus(str, Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    POSSIBLE = "possible"
    CONTRIBUTING = "contributing-factor"
    SYMPTOM = "symptom"
    INSUFFICIENT = "insufficient-evidence"


class SourceType(str, Enum):
    EVENT_LOG = "event-log"
    HISTORY_SERVER = "history-server"
    REST_API = "rest-api"
    LIVE_SESSION = "live-session"
    DRIVER_LOG = "driver-log"
    EXECUTOR_LOG = "executor-log"
    APPLICATION_LOG = "application-log"
    GC_LOG = "gc-log"
    KUBERNETES = "kubernetes"
    YARN = "yarn"
    CLOUD = "cloud"
    STREAMING_PROGRESS = "streaming-progress"
    CONFIG_SNAPSHOT = "config-snapshot"
    ENVIRONMENT_SNAPSHOT = "environment-snapshot"
    DATA_PROFILE = "data-profile"
    TRACE = "transformation-trace"
    HISTORICAL_REPORT = "historical-report"
    KNOWLEDGE_BASE = "knowledge-base"
    SPARKOPTIMIZER = "sparkoptimizer"
    USER = "user"
    STACK_TRACE = "stack-trace"
    DERIVED = "derived"


class EvidenceOrigin(str, Enum):
    ORIGINAL = "original"  # copied (and possibly redacted) from a source record
    DERIVED = "derived"  # computed by this package from other evidence


class Reliability(str, Enum):
    """How far a source can be trusted for the claim it supports."""

    AUTHORITATIVE = "authoritative"  # Spark's own record of what it did (event log, REST API)
    HIGH = "high"  # structured records from the platform (Kubernetes events, YARN diagnostics)
    MEDIUM = "medium"  # free-form logs parsed with patterns
    LOW = "low"  # user-provided or heuristic
    UNKNOWN = "unknown"

    @property
    def weight(self) -> float:
        return {"authoritative": 1.0, "high": 0.9, "medium": 0.75, "low": 0.5, "unknown": 0.4}[self.value]


class TimestampQuality(str, Enum):
    OBSERVED = "observed"  # recorded by the source
    INFERRED = "inferred"  # placed by ordering or correlation, not recorded
    ABSENT = "absent"


class InvestigationStatus(str, Enum):
    RUNNING = "running"
    COMPLETE = "complete"  # every requested source was read and analyzed
    PARTIAL = "partial"  # some sources failed or limits were reached; results are usable
    INCONCLUSIVE = "inconclusive"  # analysis ran but no hypothesis reached "possible"
    NO_INCIDENT = "no-incident"  # no failure or degradation was observed
    CANCELLED = "cancelled"
    FAILED = "failed"


class Mode(str, Enum):
    """Operating modes, from least to most intrusive."""

    OFFLINE = "offline"
    LIVE_READ_ONLY = "live-read-only"
    INSTRUMENTED = "instrumented"
    DEEP = "deep"

    @property
    def level(self) -> int:
        return ["offline", "live-read-only", "instrumented", "deep"].index(self.value)


class Scope(str, Enum):
    APPLICATION = "application"
    SESSION = "session"
    JOB = "job"
    STAGE = "stage"
    TASK = "task"
    EXECUTOR = "executor"
    DRIVER = "driver"
    SQL_EXECUTION = "sql-execution"
    STREAMING_QUERY = "streaming-query"
    MICRO_BATCH = "micro-batch"
    TRANSFORMATION = "transformation"


class Complexity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
