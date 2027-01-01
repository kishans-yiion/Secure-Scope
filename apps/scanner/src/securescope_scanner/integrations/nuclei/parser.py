"""Nuclei JSONL output parser."""

import json
from typing import Any, Dict, List


def parse_nuclei_jsonl(stdout: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for ln in stdout.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        item = json.loads(ln)
        info_obj = item.get("info", {})
        sev = str(info_obj.get("severity", "info")).lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "info"
        findings.append({
            "title": info_obj.get("name", item.get("template-id", "Nuclei Finding")),
            "description": info_obj.get("description", "Detected by Nuclei template check."),
            "category": "Template Vulnerability Check",
            "cwe_id": None,
            "severity": sev,
            "cvss_score": None,
            "confidence": "medium",
            "rule_id": f"NUCLEI-{item.get('template-id', 'MATCH')}",
            "remediation_guidance": info_obj.get("remediation", "Apply vendor or configuration remediation for this template finding."),
            "evidence": json.dumps(item, indent=2)[:1500],
        })
    return findings
