"""Subfinder tool adapter for domain-scoped passive subdomain discovery."""
import subprocess
from typing import Any, Dict


def run_subfinder(binary: str, host: str, timeout: int = 15) -> Dict[str, Any]:
    proc = subprocess.run([binary, "-d", host, "-silent", "-timeout", "6"], capture_output=True, text=True, timeout=timeout, shell=False)
    subs = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][:20]
    return {"tool": "Subfinder", "returncode": proc.returncode, "subdomains": subs}
