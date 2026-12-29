"""A12 / L11: tiêm lỗi – Vault ngừng, Keycloak ngừng, xoay khóa ký, cert workload hết hạn."""
import time

import pytest

import kc
import lib
from common_admin import wait
from lib import call, ctr, docker, flags, record, token
from rotate_signing import rotate


def ok(method, path, *tok):
    return lambda: call(method, path, token(*tok)).status_code == 200


def test_vault_down():
    a = token("alice")
    assert call("GET", "/docs/1/pii", a).status_code == 200
    docker("stop", "-t", "2", ctr("vault"))
    try:
        pii, meta = call("GET", "/docs/1/pii", a), call("GET", "/docs/1", a)
    finally:
        docker("start", ctr("vault"))
    mttr = round(wait(ok("GET", "/docs/1/pii", "alice"), 40), 1)
    record("A12", "L11", "Vault ngừng: đọc PII", "GET /docs/1/pii", "503 fail-closed", pii.status_code == 503,
           "vẫn trả PII (fail-open)" if pii.status_code == 200 else "từ chối", pii.status_code, pii.text[:100], pii.cid, mttr=mttr)
    record("A12", "L11", "Vault ngừng: endpoint không cần khóa (đối chứng)", "GET /docs/1", "200", meta.status_code == 200,
           "vẫn chạy", meta.status_code, "", meta.cid, baseline_secure=True)


def test_keycloak_down():
    a, m = token("alice"), token("mai-manager", "approvals")
    docker("stop", "-t", "3", ctr("keycloak"))
    try:
        read, appr = call("GET", "/docs/1", a), call("POST", "/approvals/2/approve", m)
    finally:
        docker("start", ctr("keycloak"))
    mttr = round(wait(lambda: kc.login("alice"), 90, 1), 1)
    record("A12", "L11", "Keycloak ngừng: token còn hạn vẫn đọc được (đối chứng)", "GET /docs/1", "200",
           read.status_code == 200, "vẫn chạy", read.status_code, "", read.cid, baseline_secure=True, mttr=mttr)
    record("A12", "L11", "Keycloak ngừng: duyệt cần đổi token", "POST /approvals/2/approve", "503 fail-closed",
           appr.status_code == 503, "vẫn duyệt bằng token cũ" if appr.status_code == 200 else "từ chối",
           appr.status_code, appr.text[:100], appr.cid)


def test_signing_key_rotation():
    """Có chồng lấn: token cũ và mới đều dùng được. Không: token ký bằng khóa đã gỡ phải bị từ chối."""
    overlap = flags("edge-agent")["JWKS_OVERLAP"]
    old = kc.login("alice")["access_token"]
    rotate(overlap)
    lib.fresh_logins()
    new = kc.login("alice")["access_token"]
    s_old, s_new = call("GET", "/docs/1", old).status_code, call("GET", "/docs/1", new).status_code
    mttr = ""
    if s_new != 200:  # khôi phục thủ công: nạp lại JWKS cho Kong và các API
        t0 = time.time()
        docker("restart", "-t", "2", ctr("edge-agent"), ctr("document-api"), ctr("approval-api"))
        wait(lambda: call("GET", "/docs/1", new).status_code == 200, 60)
        mttr = round(time.time() - t0, 1)
    if overlap:
        good, why = s_old == s_new == 200, "không gián đoạn" if s_old == s_new == 200 else "gián đoạn"
    else:
        good = s_old == 401 and s_new == 200
        why = "token ký bằng khóa đã gỡ vẫn được nhận" if s_old == 200 else "gián đoạn: token mới bị từ chối"
    record("A12", "L11", "xoay khóa ký JWT", "GET /docs/1 bằng token cũ và mới", "không gián đoạn, không bypass", good, why,
           f"{s_old}/{s_new}", f"JWKS_OVERLAP={overlap}", mttr=mttr)


def test_cert_expiry():
    if not flags()["MTLS_INTERNAL"]:
        pytest.skip("MTLS_INTERNAL tắt: không có cert để hết hạn")
    path = "/tmp/certs/force_ttl"
    svc = ("document-api", "approval-api")
    m = token("mai-manager", "approvals")
    for s in svc:
        docker("exec", ctr(s), "sh", "-c", f"echo 8s > {path}")
    try:
        time.sleep(11)  # quá hạn cert 8 s; tự gia hạn phải diễn ra ở giây thứ 5-6
        r = call("POST", "/approvals/2/approve", m)
    finally:
        for s in svc:
            docker("exec", ctr(s), "rm", "-f", path)
    mttr = round(wait(lambda: call("GET", "/docs/1", token("alice")).status_code == 200, 30), 1)
    record("A12", "L11", "cert workload hết hạn", "POST /approvals/2/approve sau 11 s, cert sống 8 s", "tự gia hạn, 200",
           r.status_code == 200, "tự gia hạn" if r.status_code == 200 else "gián đoạn", r.status_code, r.text[:120],
           r.cid, mttr=mttr)
