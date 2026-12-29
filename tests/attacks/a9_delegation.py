"""A9 / L8: confused deputy – chuyển nguyên token người dùng hay dùng token đã đổi."""
import json

from common.tokens import unverified_claims
from lib import OUT, TAG, audit, brief, call, doc_scheme, flags, probe, record, token

KEEP = ("aud", "azp", "scope", "act", "cnf", "sub", "exp", "iat")


def test_passthrough():
    t = token("mai-manager", "approvals")
    r = probe("approval-api", op="http", method="GET", url=f"{doc_scheme()}://document-api:8001/internal/docs/2/meta",
              headers={"Authorization": f"Bearer {t}"})
    record("A9", "L8", "Approval API chuyển nguyên token người dùng", "GET /internal/docs/2/meta (aud=approval-api)",
           "401 sai aud", r["status"] == 401, "được nhận" if r["status"] == 200 else "bị từ chối", r["status"],
           (r.get("body") or r.get("error"))[:140])


def test_delegated_flow():
    t = token("mai-manager", "approvals")
    corpus = {"before": {k: v for k, v in unverified_claims(t).items() if k in KEEP}}
    if flags()["TOKEN_EXCHANGE"]:
        x = probe("approval-api", op="exchange", token=t)["token"]
        corpus["after"] = {k: v for k, v in unverified_claims(x).items() if k in KEEP}
    with open(f"{OUT}/d3_tokens_{TAG}.json", "w") as f:
        json.dump(corpus, f, indent=1)
    r = call("POST", "/approvals/2/approve", t)
    ev = audit(r.cid)
    actor = {e.get("actor") for e in ev}
    record("A9", "L8", "duyệt hợp lệ, audit có actor", "POST /approvals/2/approve (mai-manager)",
           "200, act=approval-api", r.status_code == 200 and actor == {"approval-api"},
           f"actor={actor}", r.status_code, brief(ev), r.cid, kind="property")
