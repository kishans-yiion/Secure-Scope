"""Wapiti JSON output parser."""

import json
import re
from typing import Any, Dict, List


def parse_wapiti_json(raw_json: str) -> List[Dict[str, Any]]:
    data = json.loads(raw_json)
    findings: List[Dict[str, Any]] = []
    for bucket in ("vulnerabilities", "anomalies"):
        for cat, items in (data.get(bucket) or {}).items():
            if not isinstance(items, list):
                continue
            for item in items[:10]:
                lvl = int(item.get("level", 1) or 1)
                sev = "high" if lvl >= 3 else "medium" if lvl == 2 else "low"
                findings.append({
                    "title": f"Wapiti: {cat}",
                    "description": str(item.get("info", f"Detected by Wapiti under {cat}."))[:400],
                    "category": "Web Application Scan",
                    "cwe_id": None,
                    "severity": sev,
                    "cvss_score": None,
                    "confidence": "medium",
                    "rule_id": f"WAPITI-{re.sub(r'[^A-Z0-9]+', '-', cat.upper()).strip('-')[:24]}",
                    "remediation_guidance": "Review affected endpoint/parameter and apply input validation or server hardening.",
                    "evidence": json.dumps(item)[:800],
                })
    return findings
