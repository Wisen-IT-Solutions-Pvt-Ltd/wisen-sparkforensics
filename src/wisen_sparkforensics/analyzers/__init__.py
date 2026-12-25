"""Forensic analyzers. Each takes reconstructed evidence and returns typed, explainable results."""

from .dataquality import DataContract, SchemaHistory, compare_schemas, validate_contract
from .dependencies import analyze_dependencies, capture_environment, diff_environments
from .executor import analyze_executors, classify_removal
from .gc import analyze_gc_log, gc_from_model
from .memory import analyze_memory, memory_config
from .serialization import serialization_context
from .shuffle import analyze_shuffle
from .skew import analyze_skew
from .sql import analyze_sql
from .stage import analyze_stages
from .streaming import analyze_query, analyze_streaming
from .task import analyze_tasks, stragglers

__all__ = [
    "DataContract",
    "SchemaHistory",
    "analyze_dependencies",
    "analyze_executors",
    "analyze_gc_log",
    "analyze_memory",
    "analyze_query",
    "analyze_shuffle",
    "analyze_skew",
    "analyze_sql",
    "analyze_stages",
    "analyze_streaming",
    "analyze_tasks",
    "capture_environment",
    "classify_removal",
    "compare_schemas",
    "diff_environments",
    "gc_from_model",
    "memory_config",
    "serialization_context",
    "stragglers",
    "validate_contract",
]
