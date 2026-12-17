import unittest
from fastapi.testclient import TestClient
from main import app
from request_guard import MAX_REPORT_BYTES, ReportBodyLimit

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_static_assets_and_headers(self):
        for path in ("/dashboard", "/dashboard/style.css", "/dashboard/app.js"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        self.assertIn("VibeShield", self.client.get("/dashboard").text)

    def test_oversized_report(self):
        response = self.client.post("/v1/reports", content=b"x"*(MAX_REPORT_BYTES+1))
        self.assertEqual(response.status_code, 413)

    def test_streamed_body_limit(self):
        guarded = TestClient(ReportBodyLimit(app, max_bytes=20))
        response = guarded.post("/v1/reports", content=iter([b"x"*12,b"x"*12]))
        self.assertEqual(response.status_code, 413)

    def test_validation_does_not_echo_input(self):
        from unittest.mock import patch
        from uuid import uuid4
        with patch("tenant_store.authenticate", return_value=uuid4()):
            response = self.client.post("/v1/reports", json={"findings": [], "unexpected":"sensitive-test-value"})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("sensitive-test-value", response.text)
