# VibeShield backend deployment
Local development:
```sh
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export VIBESHIELD_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn main:app --host 127.0.0.1 --port 8000
```
The current API is stateless and uses one server key. Do not embed that key in browser JavaScript. The PostgreSQL migration is a schema foundation only, not integrated authentication.
Before enabling customer access: provision separate non-owner database roles, implement credential lookup with hashed high-entropy keys, set tenant context transaction-locally, test cross-tenant reads/writes using the runtime role, enforce request size and rate limits, and add TLS. Do not expose the development server publicly.
