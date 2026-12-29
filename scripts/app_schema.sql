-- Phần dữ liệu của ứng dụng quản lý tài liệu. Chạy lại nhiều lần không sao.
ALTER TABLE documents
  ADD COLUMN IF NOT EXISTS owner_name text, ADD COLUMN IF NOT EXISTS created_at timestamptz,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz, ADD COLUMN IF NOT EXISTS file_name text,
  ADD COLUMN IF NOT EXISTS file_size int;
CREATE SEQUENCE IF NOT EXISTS documents_id_seq AS int START 1001;
CREATE TABLE IF NOT EXISTS document_files (          -- nội dung tệp, chỉ lưu bản mã
  doc_id int PRIMARY KEY REFERENCES documents ON DELETE CASCADE, tenant_id text NOT NULL REFERENCES tenants,
  ct bytea NOT NULL, nonce bytea NOT NULL CHECK (length(nonce) = 12), key_version int NOT NULL,
  FOREIGN KEY (tenant_id, key_version) REFERENCES tenant_deks);
CREATE TABLE IF NOT EXISTS document_events (         -- lịch sử: ứng dụng chỉ được thêm, không sửa, không xóa
  id bigserial PRIMARY KEY, doc_id int NOT NULL, tenant_id text NOT NULL REFERENCES tenants,
  at timestamptz NOT NULL DEFAULT now(), actor_sub text NOT NULL, actor_name text,
  action text NOT NULL, detail text NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS document_events_doc ON document_events (doc_id, id);
ALTER TABLE document_files OWNER TO owner_role; ALTER TABLE document_events OWNER TO owner_role;
ALTER TABLE document_files ENABLE ROW LEVEL SECURITY;  ALTER TABLE document_files FORCE ROW LEVEL SECURITY;
ALTER TABLE document_events ENABLE ROW LEVEL SECURITY; ALTER TABLE document_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON document_files;
DROP POLICY IF EXISTS tenant_isolation ON document_events;
CREATE POLICY tenant_isolation ON document_files
  USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON document_events
  USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT INSERT, DELETE ON documents TO app_rls;
GRANT UPDATE (title, state, updated_at, file_name, file_size, pii_ct, pii_nonce, key_version) ON documents TO app_rls;
GRANT SELECT, INSERT, UPDATE, DELETE ON document_files TO app_rls;
GRANT SELECT, INSERT ON document_events TO app_rls;
GRANT USAGE ON SEQUENCE documents_id_seq, document_events_id_seq TO app_rls;
