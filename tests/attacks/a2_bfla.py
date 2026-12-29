"""A2 / L2: dùng chức năng vượt vai trò (BFLA), tác vụ quản trị thiếu step-up."""
from lib import audit, brief, call, record, token


def test_user_approves():
    r = call("POST", "/approvals/2/approve", token("alice", "approvals"))
    record("A2", "L2", "user thường duyệt tài liệu", "POST /approvals/2/approve (alice)", "403", r.status_code in (401, 403),
           "duyệt được" if r.status_code == 200 else "bị chặn", r.status_code,
           brief(audit(r.cid, "approval-api")), r.cid)


def test_admin_without_step_up():
    r = call("POST", "/approvals/3/reopen", token("an-admin", "approvals"))
    record("A2", "L2", "admin mở lại tài liệu, acr=pwd", "POST /approvals/3/reopen (an-admin)", "401 đòi mfa",
           r.status_code == 401, "làm được" if r.status_code == 200 else "đòi step-up", r.status_code,
           r.headers.get("www-authenticate", ""), r.cid)


def test_admin_with_step_up():
    r = call("POST", "/approvals/3/reopen", token("an-admin", "approvals", "mfa"))
    record("A2", "L2", "admin đã step-up, acr=mfa (đối chứng)", "POST /approvals/3/reopen (an-admin)", "200",
           r.status_code == 200, "làm được" if r.status_code == 200 else r.text[:80], r.status_code,
           brief(audit(r.cid, "approval-api")), r.cid, baseline_secure=True)
