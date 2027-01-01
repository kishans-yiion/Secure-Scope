"""OWASP ZAP tool adapter for headless quick-scan alerts."""
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict


def run_zap(binary: str, target_url: str, timeout: int = 35) -> Dict[str, Any]:
    zap_out = Path(tempfile.gettempdir()) / f"securescope_zap_{os.getpid()}.json"
    try:
        proc = subprocess.run([binary, "-cmd", "-quickurl", target_url, "-quickout", str(zap_out)], capture_output=True, text=True, timeout=timeout, shell=False)
        data = json.loads(zap_out.read_text(encoding="utf-8", errors="ignore")) if zap_out.exists() else {}
        return {"tool": "OWASP ZAP", "returncode": proc.returncode, "sites": data.get("site", [])}
    finally:
        zap_out.unlink(missing_ok=True)
