"""Local incident knowledge base (SQLite)."""

from .store import SCHEMA_VERSION, IncidentKnowledgeBase, KBRecord

__all__ = ["SCHEMA_VERSION", "IncidentKnowledgeBase", "KBRecord"]
