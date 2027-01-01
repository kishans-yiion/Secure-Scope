"""Core scanner engine entrypoints."""

from pathlib import Path
import runpy
import sys


def run_cli() -> None:
    scanner_entry = Path(__file__).resolve().parents[3] / "scanner.py"
    sys.argv[0] = str(scanner_entry)
    runpy.run_path(str(scanner_entry), run_name="__main__")
