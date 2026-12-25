"""Optional AI investigation assistant (disabled by default)."""

from .assistant import TASKS, InvestigationAssistant, OfflineProvider, build_provider, fence, injection_signals
from .base import AIProvider, AIRequest, AIResponse, Budget

__all__ = [
    "TASKS",
    "AIProvider",
    "AIRequest",
    "AIResponse",
    "Budget",
    "InvestigationAssistant",
    "OfflineProvider",
    "build_provider",
    "fence",
    "injection_signals",
]
