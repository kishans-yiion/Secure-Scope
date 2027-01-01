"""Modular entrypoint for Secure Scope Python scanning engine."""

from pathlib import Path
import runpy
import sys


def main() -> None:
    """Delegate execution to the canonical scanner engine at apps/scanner/scanner.py."""
    scanner_entry = Path(__file__).resolve().parents[2] / "scanner.py"
    sys.argv[0] = str(scanner_entry)
    runpy.run_path(str(scanner_entry), run_name="__main__")


if __name__ == "__main__":
    main()
