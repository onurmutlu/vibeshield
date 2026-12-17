"""PostgreSQL-backed report storage. Never accept a tenant ID from the client."""
import hashlib
import os
import re
from contextlib import contextmanager
from uuid import UUID

from fastapi import HTTPException


def key_digest(key: str | None) -> bytes:
    # 32 random bytes encoded by secrets.token_urlsafe(32).
    if not key or not re.fullmatch(r"vs_[A-Za-z0-9_-]{43}", key):
        raise HTTPException(401, "Invalid API credentials")
    return hashlib.sha256(key.encode("ascii")).digest()


@contextmanager
def connection(env_name: str):
    dsn = os.environ.get(env_name)
    if not dsn:
        raise HTTPException(503, "Report storage unavailable")
    try:
        import psycopg
    except ImportError:
        raise HTTPException(503, "Report storage unavailable") from None
    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            conn.execute("SET LOCAL statement_timeout = '5s'")
            yield conn
    except psycopg.Error:
        # Never return database details or connection strings to clients.
        raise HTTPException(503, "Report storage unavailable") from None


def authenticate(key: str | None) -> UUID:
    digest = key_digest(key)
    with connection("VIBESHIELD_AUTH_DSN") as conn:
        row = conn.execute(
            "SELECT tenant_id FROM api_credentials WHERE key_digest = %s AND revoked_at IS NULL",
            (digest,),
        ).fetchone()
    if row is None:
        raise HTTPException(401, "Invalid API credentials")
    return row[0]


@contextmanager
def report_transaction(tenant_id: UUID):
    with connection("VIBESHIELD_REPORT_DSN") as conn:
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
        yield conn


def save_report(tenant_id: UUID, report: dict) -> dict:
    import json
    with report_transaction(tenant_id) as conn:
        row = conn.execute(
            "INSERT INTO audit_reports (tenant_id, report) VALUES (%s, %s::jsonb) RETURNING id, created_at",
            (tenant_id, json.dumps(report)),
        ).fetchone()
    return {"id": row[0], "created_at": row[1]}


def list_reports(tenant_id: UUID, limit: int, offset: int) -> list[dict]:
    with report_transaction(tenant_id) as conn:
        rows = conn.execute(
            "SELECT id, created_at, jsonb_array_length(report->'findings'), "
            "report->'scanner_error_count' FROM audit_reports "
            "WHERE tenant_id = %s ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
            (tenant_id, limit, offset),
        ).fetchall()
    return [{"id": r[0], "created_at": r[1], "finding_count": r[2],
             "scanner_error_count": r[3]} for r in rows]


def get_report(tenant_id: UUID, report_id: UUID) -> dict:
    with report_transaction(tenant_id) as conn:
        row = conn.execute(
            "SELECT id, created_at, report FROM audit_reports WHERE tenant_id = %s AND id = %s",
            (tenant_id, report_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Report not found")
    return {"id": row[0], "created_at": row[1], "report": row[2]}
