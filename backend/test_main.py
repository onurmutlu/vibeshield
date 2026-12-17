import unittest
from unittest.mock import patch
from fastapi import HTTPException
from main import require_api_key
from main import Report, Finding, analyze, health
from pydantic import ValidationError

class ReportTests(unittest.TestCase):
    def test_auth_unconfigured(self):
        with patch.dict("os.environ", {"VIBESHIELD_API_KEY": ""}):
            with self.assertRaises(HTTPException) as error:
                require_api_key(None)
            self.assertEqual(error.exception.status_code, 503)

    def test_auth_rejects_missing_and_invalid(self):
        with patch.dict("os.environ", {"VIBESHIELD_API_KEY": "a" * 32}):
            for supplied in (None, "wrong"):
                with self.assertRaises(HTTPException) as error:
                    require_api_key(supplied)
                self.assertEqual(error.exception.status_code, 401)

    def test_auth_accepts_valid(self):
        with patch.dict("os.environ", {"VIBESHIELD_API_KEY": "a" * 32}):
            self.assertIsNone(require_api_key("a" * 32))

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
