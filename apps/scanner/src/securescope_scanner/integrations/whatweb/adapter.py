"""WhatWeb tool adapter for Ruby-based technology fingerprinting."""
import subprocess
from typing import Any, Dict


def run_whatweb(ruby_bin: str, script_path: str, target_url: str, timeout: int = 12) -> Dict[str, Any]:
    proc = subprocess.run([ruby_bin, script_path, "--color=never", "--no-errors", target_url], capture_output=True, text=True, timeout=timeout, shell=False)
    return {"tool": "WhatWeb", "returncode": proc.returncode, "output": proc.stdout.strip()[:200]}
