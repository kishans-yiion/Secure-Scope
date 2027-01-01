"""Base subprocess executor using argument arrays (shell=False)."""

import subprocess
from typing import Dict, List, Optional


def run_tool_subprocess(
    args: List[str],
    timeout: int = 30,
    stdin_data: Optional[str] = None,
) -> Dict[str, object]:
    proc = subprocess.run(
        args,
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    )
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
