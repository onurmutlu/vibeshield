import unittest
from main import Report, Finding, analyze, health
from pydantic import ValidationError

class ReportTests(unittest.TestCase):
    def test_health(self):
        self.assertEqual(health()["status"], "ok")
    def test_empty(self):
        self.assertEqual(analyze(Report(findings=[]))["status"], "no_reported_findings")
    def test_finding(self):
        finding = Finding(engine="semgrep", rule_id="test", severity="WARNING")
        result = analyze(Report(findings=[finding]))
        self.assertEqual(result["severity_counts"], {"WARNING": 1})
        self.assertEqual(result["status"], "review_required")
    def test_scanner_error(self):
        self.assertEqual(analyze(Report(findings=[], scanner_error_count=1))["status"], "review_required")
    def test_invalid_line(self):
        with self.assertRaises(ValidationError):
            Finding(engine="semgrep", rule_id="test", severity="WARNING", line=0)

if __name__ == "__main__":
    unittest.main()
