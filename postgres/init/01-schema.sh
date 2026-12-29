#!/bin/sh
# Chủ bảng là "owner_role" (không đăng nhập); ứng dụng dùng app_rls: không superuser, không sở hữu bảng.
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v app_pw="$DB_APP_PASSWORD" -v hook_pw="$DB_WEBHOOK_PASSWORD" -v super_pw="$DB_SUPER_PASSWORD" <<'SQL'
CREATE ROLE owner_role NOLOGIN;
CREATE ROLE app_rls LOGIN PASSWORD :'app_pw' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE webhook_app LOGIN PASSWORD :'hook_pw' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE app_super NOLOGIN SUPERUSER PASSWORD :'super_pw';  -- chỉ baseline mới bật LOGIN
CREATE TABLE tenants (id text PRIMARY KEY);
CREATE TABLE tenant_deks (
  tenant_id text REFERENCES tenants, key_version int, dek_wrapped text NOT NULL,
  PRIMARY KEY (tenant_id, key_version));
CREATE TABLE documents (
  id int PRIMARY KEY, tenant_id text NOT NULL REFERENCES tenants, owner_sub text NOT NULL,
  title text NOT NULL, state text NOT NULL CHECK (state IN ('Draft','Submitted','Approved','Rejected')),
  pii_ct bytea NOT NULL, pii_nonce bytea NOT NULL CHECK (length(pii_nonce) = 12), key_version int NOT NULL,
  FOREIGN KEY (tenant_id, key_version) REFERENCES tenant_deks);
CREATE INDEX ON documents (tenant_id, owner_sub);
CREATE TABLE webhook_nonces (nonce text PRIMARY KEY, seen_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE webhook_idempotency (event_id text PRIMARY KEY);
CREATE TABLE webhook_events (id bigserial PRIMARY KEY, event_id text NOT NULL, doc_id int NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE tenants OWNER TO owner_role; ALTER TABLE tenant_deks OWNER TO owner_role;
ALTER TABLE documents OWNER TO owner_role;
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;   ALTER TABLE documents FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_deks ENABLE ROW LEVEL SECURITY; ALTER TABLE tenant_deks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON documents
  USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON tenant_deks USING (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT ON documents, tenant_deks TO app_rls;
GRANT UPDATE (title, state) ON documents TO app_rls;
GRANT SELECT, INSERT, DELETE ON webhook_nonces TO webhook_app;
GRANT SELECT, INSERT ON webhook_idempotency, webhook_events TO webhook_app;
GRANT USAGE ON SEQUENCE webhook_events_id_seq TO webhook_app;
SQL
