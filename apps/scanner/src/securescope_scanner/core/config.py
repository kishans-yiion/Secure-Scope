"""Core configuration constants and tool paths for Secure Scope scanner."""

import os
from pathlib import Path

SCANNER_NAME = "securescope-passive-python"
SCANNER_VERSION = "2.1.0"
MAX_BODY_READ = 65536
REQUEST_TIMEOUT = 10

SCANNER_ROOT = Path(__file__).resolve().parents[3]
BIN_DIR = SCANNER_ROOT / "bin"
PLATFORM_BIN_DIR = BIN_DIR / ("windows" if os.name == "nt" else "linux")
TOOLS_DIR = SCANNER_ROOT / "tools"
