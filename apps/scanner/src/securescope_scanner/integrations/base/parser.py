"""Base output parser for external security tools."""

from abc import ABC, abstractmethod
from typing import Any, Dict, List


class BaseToolParser(ABC):
    @abstractmethod
    def parse(self, raw_output: str) -> List[Dict[str, Any]]:
        """Parse raw tool output into normalized finding dicts."""
