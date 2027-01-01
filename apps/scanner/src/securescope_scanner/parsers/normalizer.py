"""Output normalizer for scanner findings."""

from typing import Any, Dict, List


def normalize_findings(raw_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for item in raw_findings:
        normalized.append({
            "rule_id": item.get("rule_id", "GENERIC"),
            "title": item.get("title", "Security Finding"),
            "severity": str(item.get("severity", "info")).lower(),
            "affected_url": item.get("affected_url", ""),
            "remediation_guidance": item.get("remediation_guidance", "Apply security best practices."),
            **{k: v for k, v in item.items() if k not in {"rule_id", "title", "severity", "affected_url", "remediation_guidance"}},
        })
    return normalized
