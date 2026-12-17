-- Initial PostgreSQL schema. Apply with a privileged migration role.
-- Runtime role must not own tables or have BYPASSRLS.
BEGIN;
CREATE TABLE tenants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE api_credentials (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_digest bytea NOT NULL UNIQUE CHECK (octet_length(key_digest) = 32),
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE audit_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_reports_tenant_created ON audit_reports (tenant_id, created_at DESC);
ALTER TABLE audit_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_reports_tenant ON audit_reports
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- No public grants. Provision separate authentication and report roles
-- before connecting the API. Set app.tenant_id transaction-locally
-- only from a verified credential, never from a request parameter.
REVOKE ALL ON tenants, api_credentials, audit_reports FROM PUBLIC;
COMMIT;
