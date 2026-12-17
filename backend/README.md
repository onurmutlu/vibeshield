# VibeShield Security API v0.3

Local development (stateless analysis):
```sh
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export VIBESHIELD_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn main:app --host 127.0.0.1 --port 8000
```

## Tenant report storage (staging)

Apply migrations 001 and 002 once as a privileged database administrator in a dedicated database. Create two separate LOGIN roles with strong unique passwords, granting only `vibeshield_auth` to the authentication login and only `vibeshield_reports` to the report login. Neither login may own tables, be superuser or have BYPASSRLS. Use encrypted connections in deployed environments.

Set `VIBESHIELD_AUTH_DSN` and `VIBESHIELD_REPORT_DSN` in the backend's secret environment (never in the web frontend). Missing DSNs cause storage endpoints to fail closed. Provision tenant and credentials using a privileged operator: generate a key with `"vs_" + secrets.token_urlsafe(32)`, insert the tenant, then insert the SHA-256 digest of the complete key (32 bytes) and tenant UUID into api_credentials. Distribute the plaintext key once over a secure channel and revoke it by setting revoked_at. Never store or log plaintext keys. Do not use the admin connection for API requests.

| Method | Path | Authentication |
|---|---|---|
| POST | /v1/reports/analyze | Legacy server key; no persistence |
| POST | /v1/reports | Tenant key; store and analyze |
| GET | /v1/reports?limit=25&offset=0 | Tenant key; paginated history |
| GET | /v1/reports/{id} | Tenant key; own report only |

All keys use X-API-Key. Tenant IDs are derived from verified credentials, not supplied by the client. This API accepts normalized scanner reports, not arbitrary source code.

## Verification

Run `python -m unittest -v`. Real database tests require a disposable migrated database and both runtime DSNs plus VIBESHIELD_TEST_ADMIN_DSN (admin connection used only by test fixtures). Never point these tests at production. Tests check cross-tenant reads and writes, key revocation and API boundaries.

## Customer dashboard

Open `http://127.0.0.1:8000/dashboard` after configuring the tenant database. The dashboard uses the same-origin API, with a tenant key held only in volatile JavaScript memory; sign out or close the page to clear it. It imports normalized JSON reports, lists paginated history and displays individual findings. It does not initiate repository scans. The API rejects report bodies larger than 8 MiB and does not echo validation input.

Public deployment remains gated on rate limits, TLS, secure provisioning/rotation, retention and backup policy. Use a reverse proxy with connection/request timeouts and limits. The static marketing site is not connected to this API.
