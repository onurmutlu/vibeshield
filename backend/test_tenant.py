import unittest
from unittest.mock import patch
from uuid import uuid4
from fastapi.testclient import TestClient
from fastapi import HTTPException
from main import app
from tenant_store import key_digest

class TenantEndpointTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.tenant = uuid4()

    def test_invalid_key_rejected(self):
        self.assertEqual(self.client.get("/v1/reports").status_code, 401)
        self.assertEqual(self.client.get("/v1/reports", headers={"X-API-Key": "bad"}).status_code, 401)

    def test_valid_format_without_database_fails_closed(self):
        with patch.dict("os.environ", {"VIBESHIELD_AUTH_DSN": ""}):
            res = self.client.get("/v1/reports", headers={"X-API-Key": "vs_" + "a"*43})
        self.assertEqual(res.status_code, 503)

    def test_digest(self):
        self.assertEqual(len(key_digest("vs_" + "a"*43)), 32)
        self.assertNotEqual(key_digest("vs_" + "a"*43), key_digest("vs_" + "b"*43))

    def test_report_create_uses_authenticated_tenant(self):
        with patch("tenant_store.authenticate", return_value=self.tenant), patch("tenant_store.save_report", return_value={"id": str(uuid4())}) as save:
            res = self.client.post("/v1/reports", json={"findings": []})
            self.assertEqual(res.status_code, 201)
            self.assertEqual(res.headers["Cache-Control"], "no-store")
            self.assertEqual(save.call_args.args[0], self.tenant)
            res = self.client.post("/v1/reports", json={"findings": [], "tenant_id": str(uuid4())})
            self.assertEqual(res.status_code, 422)

    def test_history_pagination(self):
        with patch("tenant_store.authenticate", return_value=self.tenant), patch("tenant_store.list_reports", return_value=[]) as history:
            self.assertEqual(self.client.get("/v1/reports?limit=101").status_code, 422)
            res = self.client.get("/v1/reports?limit=3&offset=2")
            self.assertEqual(res.status_code, 200)
            history.assert_called_once_with(self.tenant, 3, 2)

    def test_other_tenant_report_not_found(self):
        with patch("tenant_store.authenticate", return_value=self.tenant), patch("tenant_store.get_report", side_effect=HTTPException(404, "Report not found")) as get:
            report_id = uuid4()
            res = self.client.get(f"/v1/reports/{report_id}")
            self.assertEqual(res.status_code, 404)
            get.assert_called_once_with(self.tenant, report_id)
