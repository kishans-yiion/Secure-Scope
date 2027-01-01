import json
import sys
from pathlib import Path
import unittest

SRC_DIR = Path(__file__).resolve().parents[2] / "src"
sys.path.insert(0, str(SRC_DIR))

from securescope_scanner.integrations.wapiti.parser import parse_wapiti_json  # noqa: E402
from securescope_scanner.integrations.nmap.parser import parse_nmap_output  # noqa: E402
from securescope_scanner.integrations.nuclei.parser import parse_nuclei_jsonl  # noqa: E402
from securescope_scanner.integrations.zap.parser import parse_zap_json  # noqa: E402


class TestToolParsers(unittest.TestCase):
    def test_wapiti_parser(self):
        sample = json.dumps({
            "vulnerabilities": {"Cross Site Scripting": [{"level": 3, "info": "Reflected XSS on /search"}]},
            "anomalies": {"CSP": [{"level": 1, "info": "Missing CSP"}]},
        })
        findings = parse_wapiti_json(sample)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertTrue(findings[0]["rule_id"].startswith("WAPITI-"))

    def test_nmap_parser(self):
        sample = "80/tcp open http\n443/tcp open https\n"
        findings = parse_nmap_output(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "EXT-NMAP-OPEN-PORTS")

    def test_nuclei_parser(self):
        sample = json.dumps({"template-id": "http-missing-headers", "info": {"name": "Missing Header", "severity": "low"}})
        findings = parse_nuclei_jsonl(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "NUCLEI-http-missing-headers")

    def test_zap_parser(self):
        sample = json.dumps({"site": [{"alerts": [{"name": "X-Frame-Options Missing", "riskdesc": "Medium (Medium)", "pluginid": "10020", "cweid": "1021"}]}]})
        findings = parse_zap_json(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertEqual(findings[0]["cwe_id"], "CWE-1021")


if __name__ == "__main__":
    unittest.main()
