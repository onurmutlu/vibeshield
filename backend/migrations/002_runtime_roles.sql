-- Run as schema owner/administrator. Provision LOGIN users separately and
-- grant exactly one of these group roles to each. Never grant ownership.
BEGIN;
CREATE ROLE vibeshield_auth NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vibeshield_reports NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO vibeshield_auth, vibeshield_reports;
GRANT SELECT (tenant_id, key_digest, revoked_at) ON api_credentials TO vibeshield_auth;
GRANT SELECT, INSERT ON audit_reports TO vibeshield_reports;
COMMIT;
