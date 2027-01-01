"""Nuclei tool adapter for template-based JSONL vulnerability checks."""
import json
import subprocess
from typing import Any, Dict, List


def run_nuclei(binary: str, target_url: str, timeout: int = 20) -> Dict[str, Any]:
    proc = subprocess.run([binary, "-u", target_url, "-jsonl", "-silent", "-duc", "-timeout", "5"], capture_output=True, text=True, timeout=timeout, shell=False)
    matches: List[Dict[str, Any]] = []
    for ln in proc.stdout.splitlines():
        ln = ln.strip()
        if ln:
            try:
                matches.append(json.loads(ln))
            except Exception:
                pass
    return {"tool": "Nuclei", "returncode": proc.returncode, "matches": matches}
