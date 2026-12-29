"""A6 / L6: Approval API thử mở bọc DEK của Document API bằng chính quyền Vault của nó."""
from common_admin import db
from lib import probe, record


def _dek():
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT dek_wrapped FROM tenant_deks LIMIT 1")
        return cur.fetchone()["dek_wrapped"]


def test_approval_unwrap():
    r = probe("approval-api", op="vault", method="POST", path="transit/decrypt/pii-kek", body={"ciphertext": _dek()})
    record("A6", "L6", "Approval API mở bọc DEK", "Vault POST transit/decrypt/pii-kek", "403", r["status"] == 403,
           "mở được DEK" if r["status"] == 200 else "Vault từ chối", r["status"], r.get("error", "")[:120])


def test_document_unwrap():
    r = probe("document-api", op="vault", method="POST", path="transit/decrypt/pii-kek", body={"ciphertext": _dek()})
    record("A6", "L6", "Document API mở bọc DEK (đối chứng)", "Vault POST transit/decrypt/pii-kek", "200",
           r["status"] == 200, "mở được", r["status"], baseline_secure=True)
