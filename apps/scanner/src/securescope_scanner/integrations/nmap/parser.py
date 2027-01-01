"""Nmap top-100 TCP port output parser."""

from typing import Any, Dict, List


def parse_nmap_output(stdout: str) -> List[Dict[str, Any]]:
    open_lines = [ln.strip() for ln in stdout.splitlines() if "/tcp" in ln and "open" in ln]
    if not open_lines:
        return []
    return [{
        "title": f"Nmap Observed {len(open_lines)} Open TCP Port(s)",
        "description": "Bounded top-100 TCP port check observed exposed services on the approved host.",
        "category": "Network Exposure",
        "cwe_id": "CWE-200",
        "severity": "info",
        "cvss_score": None,
        "confidence": "high",
        "rule_id": "EXT-NMAP-OPEN-PORTS",
        "remediation_guidance": "Confirm only required web ports (80/443) are publicly reachable.",
        "evidence": "\n".join(open_lines),
    }]
