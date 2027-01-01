"""Abstract base adapter for external security tools."""

from abc import ABC, abstractmethod
from typing import Any, Dict


class BaseToolAdapter(ABC):
    tool_id: str = ""
    tool_name: str = ""

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the tool binary or runtime is available."""

    @abstractmethod
    def run(self, target: str, timeout: int = 30) -> Dict[str, Any]:
        """Execute the tool against a validated target."""
