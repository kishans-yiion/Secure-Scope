"""dnsx tool adapter for live DNS verification."""
import subprocess
from typing import Any, Dict


def run_dnsx(binary: str, host: str, timeout: int = 8) -> Dict[str, Any]:
    proc = subprocess.run([binary, "-silent", "-resp"], input=f"{host}\n", capture_output=True, text=True, timeout=timeout, shell=False)
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][:10]
    return {"tool": "dnsx", "returncode": proc.returncode, "records": lines}
