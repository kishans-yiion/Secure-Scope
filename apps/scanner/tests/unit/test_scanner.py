import sys
from pathlib import Path
import unittest

SCANNER_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SCANNER_DIR))
import scanner  # noqa: E402


class TestScannerSecurityAndInventory(unittest.TestCase):
    def test_blocked_ips(self):
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe"):
            self.assertTrue(scanner.is_blocked_ip(ip), f"Expected {ip} to be blocked")
        self.assertFalse(scanner.is_blocked_ip("93.184.216.34"))
        self.assertFalse(scanner.is_blocked_ip("64:ff9b::2eca:9c4c"))

    def test_inventory_contains_core_tools(self):
        tools = {t["id"]: t for t in scanner.detect_tool_inventory()}
        for key in ("python-dns-http", "dnspython", "curl", "nmap", "wapiti", "nuclei", "subfinder", "httpx", "owasp-zap"):
            self.assertIn(key, tools)


if __name__ == "__main__":
    unittest.main()
