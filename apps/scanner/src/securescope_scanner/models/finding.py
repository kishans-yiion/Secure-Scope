"""Normalized finding and scan models."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class FindingModel:
    rule_id: str
    title: str
    severity: str
    affected_url: str
    remediation_guidance: str
    category: str = "general"
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    description: Optional[str] = None
    root_cause: Optional[str] = None
    potential_impact: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)
