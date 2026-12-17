from collections import Counter
from typing import Literal
import os
import secrets
from fastapi import FastAPI, Depends, HTTPException, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field, ConfigDict
from fastapi.exceptions import RequestValidationError
from starlette.responses import FileResponse, JSONResponse
from pathlib import Path
from request_guard import ReportBodyLimit

app = FastAPI(title="VibeShield Security API", version="0.3.0")

app.add_middleware(ReportBodyLimit)

@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    # Do not echo untrusted values, file paths or possible credentials.
    return JSONResponse({"detail": "Invalid request"}, status_code=422)

DASHBOARD = Path(__file__).resolve().parent / "dashboard"
DASHBOARD_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}

@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(DASHBOARD / "index.html", headers=DASHBOARD_HEADERS, media_type="text/html")

@app.get("/dashboard/style.css", include_in_schema=False)
def dashboard_style():
    return FileResponse(DASHBOARD / "style.css", headers=DASHBOARD_HEADERS, media_type="text/css")

@app.get("/dashboard/app.js", include_in_schema=False)
def dashboard_script():
    return FileResponse(DASHBOARD / "app.js", headers=DASHBOARD_HEADERS, media_type="application/javascript")

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

def require_api_key(provided: str | None = Security(api_key_header)):
    expected = os.environ.get("VIBESHIELD_API_KEY", "")
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="API authentication not configured")
    if not provided or not secrets.compare_digest(provided.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid API credentials")

class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine: Literal["semgrep", "gitleaks", "osv"]
    rule_id: str = Field(min_length=1, max_length=512)
    path: str | None = Field(default=None, max_length=1024)
    line: int | None = Field(default=None, ge=1)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "ERROR", "WARNING", "INFO", "UNKNOWN"]

class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1] = 1
    findings: list[Finding] = Field(max_length=5000)
    scanner_error_count: int = Field(ge=0, default=0)

@app.get("/health")
def health():
    return {"status": "ok", "version": "0.3.0"}

@app.post("/v1/reports/analyze", dependencies=[Depends(require_api_key)])
def analyze(report: Report):
    counts = Counter(f.severity for f in report.findings)
    engines = Counter(f.engine for f in report.findings)
    return {
        "finding_count": len(report.findings),
        "severity_counts": dict(counts),
        "engine_counts": dict(engines),
        "scanner_error_count": report.scanner_error_count,
        "status": "review_required" if report.findings or report.scanner_error_count else "no_reported_findings",
        "assurance": "Report analysis only; not a security certification."
    }


# Tenant endpoints are independent of the legacy stateless server-key endpoint.
from uuid import UUID
from fastapi import Query, Response
import tenant_store


def require_tenant(provided: str | None = Security(api_key_header)) -> UUID:
    return tenant_store.authenticate(provided)


@app.post("/v1/reports", status_code=201)
def store_report(report: Report, response: Response, tenant: UUID = Depends(require_tenant)):
    response.headers["Cache-Control"] = "no-store"
    return {**tenant_store.save_report(tenant, report.model_dump(mode="json")),
            "analysis": analyze(report)}


@app.get("/v1/reports")
def report_history(response: Response, tenant: UUID = Depends(require_tenant),
                   limit: int = Query(25, ge=1, le=100),
                   offset: int = Query(0, ge=0, le=10000)):
    response.headers["Cache-Control"] = "no-store"
    return {"items": tenant_store.list_reports(tenant, limit, offset),
            "limit": limit, "offset": offset}


@app.get("/v1/reports/{report_id}")
def report_detail(report_id: UUID, response: Response, tenant: UUID = Depends(require_tenant)):
    response.headers["Cache-Control"] = "no-store"
    return tenant_store.get_report(tenant, report_id)
