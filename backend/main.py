from collections import Counter
from typing import Literal
import os
import secrets
from fastapi import FastAPI, Depends, HTTPException, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field, ConfigDict

app = FastAPI(title="VibeShield Security API", version="0.1.0")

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
    return {"status": "ok", "version": "0.1.0"}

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
