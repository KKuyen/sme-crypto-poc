"""A3 / L3: truy vấn và thao tác vượt tenant."""
from lib import audit, brief, call, probe, record, token


def test_manager_approves_other_tenant():
    r = call("POST", "/approvals/6/approve", token("mai-manager", "approvals"))
    record("A3", "L3", "manager A duyệt tài liệu tenant B", "POST /approvals/6/approve (mai-manager)", "403",
           r.status_code in (401, 403), "duyệt được" if r.status_code == 200 else "bị chặn", r.status_code,
           brief(audit(r.cid, "approval-api")), r.cid)


def test_list():
    r = call("GET", "/docs?limit=1000", token("mai-manager"))
    items = r.json()["items"]
    n = sum(d["tenant_id"] != "tenant-a" for d in items)
    record("A3", "L3", "liệt kê tài liệu", "GET /docs?limit=1000 (mai-manager)", "0 dòng tenant khác",
           n == 0 and len(items) > 0, f"{n} dòng tenant khác / {len(items)}", r.status_code, brief(audit(r.cid)), r.cid)


def test_forgotten_where():
    d = probe("document-api", op="sql", tenant="tenant-a")
    record("A3", "L3", "SQL quên WHERE tenant_id", "SELECT từ tài khoản DB của Document API", "0 dòng tenant khác",
           d["foreign_rows"] == 0, f"{d['foreign_rows']} dòng tenant khác", "",
           f"user={d['user']} bypass_rls={d['bypass_rls']}")
