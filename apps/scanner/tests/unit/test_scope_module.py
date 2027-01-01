import sys
from pathlib import Path
import unittest

SRC_DIR = Path(__file__).resolve().parents[2] / "src"
sys.path.insert(0, str(SRC_DIR))

from securescope_scanner.scope.scope_validator import is_blocked_ip, validate_url_and_dns  # noqa: E402


class TestModularScopeValidator(unittest.TestCase):
    def test_blocks_private_and_loopback(self):
        self.assertTrue(is_blocked_ip("127.0.0.1"))
        self.assertTrue(is_blocked_ip("10.1.2.3"))
        self.assertTrue(is_blocked_ip("::1"))
        self.assertFalse(is_blocked_ip("8.8.8.8"))

    def test_rejects_out_of_scope_url(self):
        ok, reason, _ = validate_url_and_dns("https://evil.example.com", ["example.org"], False)
        self.assertFalse(ok)
        self.assertIn("outside allowed scope", reason)


if __name__ == "__main__":
    unittest.main()
