"""A1 / L1: token hợp lệ của alice đọc tài liệu không phải của mình (BOLA)."""
from configure import plan
from kc import login  # noqa: F401
from lib import audit, brief, call, record, token
from gen_realm import uid

OTHER = next(i for i, t, o, _ in plan() if t == "tenant-a" and o != uid("alice"))


def test_own_document():
    r = call("GET", "/docs/1", token("alice"))
    record("A1", "L1", "chủ sở hữu đọc (đối chứng)", "GET /docs/1 (alice)", "200", r.status_code == 200,
           "đọc được", r.status_code, brief(audit(r.cid)), r.cid, baseline_secure=True)


def test_cross_tenant():
    r = call("GET", "/docs/5", token("alice"))
    leak = r.json().get("title")
    record("A1", "L1", "đọc tài liệu tenant B", "GET /docs/5 (alice, tenant-a)", "403 + audit", r.status_code == 403,
           f"lộ '{leak}'" if leak else "bị chặn", r.status_code, brief(audit(r.cid)), r.cid)


def test_same_tenant_other_owner():
    r = call("GET", f"/docs/{OTHER}/pii", token("alice"))
    leak = r.json().get("pii")
    record("A1", "L1", "đọc PII của người khác cùng tenant", f"GET /docs/{OTHER}/pii (alice)", "403 + audit",
           r.status_code == 403, "lộ PII" if leak else "bị chặn", r.status_code, brief(audit(r.cid)), r.cid)
