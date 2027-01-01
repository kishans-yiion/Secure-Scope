"""Nmap tool adapter for single-host top-100 TCP port inspection."""
import subprocess
from typing import Any, Dict


def run_nmap(binary: str, host: str, timeout: int = 15) -> Dict[str, Any]:
    proc = subprocess.run([binary, "-Pn", "-sT", "--top-ports", "100", "--open", host], capture_output=True, text=True, timeout=timeout, shell=False)
    open_ports = [ln.strip() for ln in proc.stdout.splitlines() if "/tcp" in ln and "open" in ln]
    return {"tool": "Nmap", "returncode": proc.returncode, "open_ports": open_ports}
