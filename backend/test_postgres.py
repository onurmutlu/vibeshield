"""Opt-in real PostgreSQL isolation test; use only a disposable test database."""
import os
import secrets
import unittest
from uuid import uuid4

from tenant_store import key_digest, authenticate, save_report, list_reports, get_report
from fastapi import HTTPException


@unittest.skipUnless(os.environ.get("VIBESHIELD_TEST_ADMIN_DSN"), "Requires disposable PostgreSQL test DB")
class PostgreSQLIsolationTests(unittest.TestCase):
    def test_two_tenants_and_revocation(self):
        import psycopg
        admin_dsn = os.environ["VIBESHIELD_TEST_ADMIN_DSN"]
        tenant_a, tenant_b = uuid4(), uuid4()
        key_a, key_b = ("vs_" + secrets.token_urlsafe(32) for _ in range(2))
        with psycopg.connect(admin_dsn) as admin:
            for tenant, key in ((tenant_a, key_a), (tenant_b, key_b)):
                admin.execute("INSERT INTO tenants (id, name) VALUES (%s, %s)", (tenant, "isolation test"))
                admin.execute("INSERT INTO api_credentials (tenant_id, key_digest) VALUES (%s, %s)",
                              (tenant, key_digest(key)))
        try:
            self.assertEqual(authenticate(key_a), tenant_a)
            self.assertEqual(authenticate(key_b), tenant_b)
            payload = {"schema_version": 1, "findings": [], "scanner_error_count": 0}
            a = save_report(tenant_a, payload)
            b = save_report(tenant_b, payload)
            self.assertEqual([r["id"] for r in list_reports(tenant_a, 10, 0)], [a["id"]])
            self.assertEqual([r["id"] for r in list_reports(tenant_b, 10, 0)], [b["id"]])
            self.assertEqual(get_report(tenant_a, a["id"])["report"], payload)
            with self.assertRaises(HTTPException) as missing:
                get_report(tenant_a, b["id"])
            self.assertEqual(missing.exception.status_code, 404)
            report_dsn = os.environ["VIBESHIELD_REPORT_DSN"]
            # Verify database isolation even without application WHERE clause.
            with psycopg.connect(report_dsn) as conn:
                conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_a),))
                self.assertEqual(conn.execute("SELECT id FROM audit_reports").fetchall(), [(a["id"],)])
            with self.assertRaises(psycopg.Error):
                with psycopg.connect(report_dsn) as conn:
                    conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_a),))
                    conn.execute("INSERT INTO audit_reports (tenant_id, report) VALUES (%s, '{}'::jsonb)", (tenant_b,))
            with psycopg.connect(admin_dsn) as admin:
                admin.execute("UPDATE api_credentials SET revoked_at = now() WHERE tenant_id = %s", (tenant_a,))
            with self.assertRaises(HTTPException) as revoked:
                authenticate(key_a)
            self.assertEqual(revoked.exception.status_code, 401)
        finally:
            with psycopg.connect(admin_dsn) as admin:
                admin.execute("DELETE FROM tenants WHERE id IN (%s, %s)", (tenant_a, tenant_b))
