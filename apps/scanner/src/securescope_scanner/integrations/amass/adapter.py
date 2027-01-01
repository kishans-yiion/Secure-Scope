"""OWASP Amass tool adapter for bounded passive asset mapping."""
import subprocess
from typing import Any, Dict


def run_amass(binary: str, host: str, timeout: int = 12) -> Dict[str, Any]:
    proc = subprocess.run([binary, "enum", "-passive", "-d", host, "-timeout", "1"], capture_output=True, text=True, timeout=timeout, shell=False)
    assets = [ln.strip() for ln in proc.stdout.splitlines() if host in ln][:15]
    return {"tool": "OWASP Amass", "returncode": proc.returncode, "assets": assets}
