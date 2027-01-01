import json
import subprocess
import sys
from pathlib import Path
import unittest

SCANNER_PY = Path(__file__).resolve().parents[2] / "scanner.py"


class TestScannerOnlyToolCli(unittest.TestCase):
    def test_inventory_only_returns_tools(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(SCANNER_PY),
                "--url",
                "https://example.com",
                "--allowed-hosts",
                '["example.com"]',
                "--inventory-only",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)
        self.assertIn("tools", payload)
        self.assertTrue(len(payload["tools"]) >= 10)


if __name__ == "__main__":
    unittest.main()
