"""OWASP ZAP JSON output parser."""

import json
from typing import Any, Dict, List


def parse_zap_json(raw_json: str) -> List[Dict[str, Any]]:
    data = json.loads(raw_json)
    findings: List[Dict[str, Any]] = []
    for site in data.get("site") or []:
        for alert in (site.get("alerts") or [])[:15]:
            risk_desc = str(alert.get("riskdesc", "Low")).lower()
            sev = "high" if "high" in risk_desc else "medium" if "medium" in risk_desc else "low" if "low" in risk_desc else "info"
            findings.append({
                "title": f"OWASP ZAP: {alert.get('name', 'Alert')}",
                "description": str(alert.get("desc", "Detected by OWASP ZAP quick scan."))[:400],
                "category": "Web Application Scan",
                "cwe_id": f"CWE-{alert['cweid']}" if alert.get("cweid") else None,
                "severity": sev,
                "cvss_score": None,
                "confidence": "medium",
                "rule_id": f"ZAP-{alert.get('pluginid', 'ALERT')}",
                "remediation_guidance": str(alert.get("solution", "Apply OWASP ZAP remediation guidance."))[:400],
                "evidence": json.dumps(alert)[:800],
            })
    return findings
