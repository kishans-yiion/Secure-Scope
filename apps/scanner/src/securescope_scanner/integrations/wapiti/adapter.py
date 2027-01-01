"""Wapiti tool adapter for bounded web application scanning."""
import subprocess
from typing import Any, Dict


def run_wapiti(binary: str, target_url: str, timeout: int = 20) -> Dict[str, Any]:
    proc = subprocess.run([binary, "-u", target_url, "--max-scan-time", "15", "--flush-session"], capture_output=True, text=True, timeout=timeout, shell=False)
    return {"tool": "Wapiti", "returncode": proc.returncode, "stdout": proc.stdout[:1000]}
