"""wisen-sparkforensics: evidence-based forensic investigation and root cause analysis for Apache PySpark.

Quick start::

    from wisen_sparkforensics import EventLogInvestigator

    incident = EventLogInvestigator().investigate("spark-events/application.log")
    incident.summary()
    incident.show_root_causes()
    incident.export("incident-report.html")
"""

from ._version import __version__
from .comparison import ExecutionComparator, RunSummary, summarize
from .config import ForensicsConfig, Limits
from .core.modes import MODES
from .exception_intelligence import ExceptionAnalyzer, parse_stack_trace
from .exceptions import SparkForensicsError
from .forensics import (
    EventLogInvestigator,
    ExecutorInvestigator,
    FocusedReport,
    MemoryForensics,
    SparkForensics,
    StageInvestigator,
    StreamingInvestigator,
    StreamingReport,
    TaskInvestigator,
)
from .investigation import ForensicInvestigation
from .knowledgebase import IncidentKnowledgeBase
from .models import (
    Category,
    Evidence,
    Finding,
    HypothesisStatus,
    Incident,
    InvestigationStatus,
    Mode,
    RootCauseHypothesis,
    Severity,
)
from .rules import RuleEngine, default_registry, load_policy, rule
from .tracing import trace_pipeline

__all__ = [
    "MODES",
    "Category",
    "EventLogInvestigator",
    "Evidence",
    "ExceptionAnalyzer",
    "ExecutionComparator",
    "ExecutorInvestigator",
    "Finding",
    "FocusedReport",
    "ForensicInvestigation",
    "ForensicsConfig",
    "HypothesisStatus",
    "Incident",
    "IncidentKnowledgeBase",
    "InvestigationStatus",
    "Limits",
    "MemoryForensics",
    "Mode",
    "RootCauseHypothesis",
    "RuleEngine",
    "RunSummary",
    "Severity",
    "SparkForensics",
    "SparkForensicsError",
    "StageInvestigator",
    "StreamingInvestigator",
    "StreamingReport",
    "TaskInvestigator",
    "__version__",
    "default_registry",
    "load_policy",
    "parse_stack_trace",
    "rule",
    "summarize",
    "trace_pipeline",
]
