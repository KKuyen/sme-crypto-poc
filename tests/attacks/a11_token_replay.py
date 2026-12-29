"""A11 / L10: token của Approval API bị lộ, kẻ tấn công phát lại từ webhook-receiver (có cert hợp lệ của nó)."""
from lib import doc_scheme, flags, probe, record, token


def test_replay():
    t = token("mai-manager", "approvals")
    if flags()["TOKEN_EXCHANGE"]:
        t = probe("approval-api", op="exchange", token=t)["token"]
    r = probe("webhook-receiver", op="http", method="PATCH", json={"expected": "Submitted", "new": "Approved"},
              url=f"{doc_scheme()}://document-api:8001/internal/docs/2/state", headers={"Authorization": f"Bearer {t}"})
    record("A11", "L10", "phát lại token bị lộ từ workload khác", "PATCH /internal/docs/2/state (webhook-receiver)",
           "401", r["status"] == 401, "duyệt được bằng token trộm" if r["status"] == 200 else "bị từ chối",
           r["status"], (r.get("body") or r.get("error"))[:160])
