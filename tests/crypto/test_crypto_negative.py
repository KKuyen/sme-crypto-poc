"""Kiểm thử mật mã âm tính: kẻ tấn công ghi được vào DB, đọc được bản sao DB, hoặc đứng giữa kênh truyền.
Chạy ở chế độ mitigated. Kết quả: results/crypto_negative.csv"""
import csv
import os
import socket
import ssl

import pytest

import kc
from common_admin import db
from lib import ROOT, call, probe, token

CSV = f"{ROOT}/results/crypto_negative.csv"
HEAD = ["id", "case", "expected", "observed", "passed"]
if os.path.exists(CSV):
    os.remove(CSV)


def rec(i, case, expected, observed, ok):
    new = not os.path.exists(CSV)
    with open(CSV, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(HEAD)
        w.writerow([i, case, expected, observed, ok])
    assert ok, f"{case}: {observed}"


def flip(b, i=0):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


def row(cur, i):
    cur.execute("SELECT pii_ct, pii_nonce FROM documents WHERE id=%s", (i,))
    return cur.fetchone()


def put(cur, i, ct, nonce):
    cur.execute("UPDATE documents SET pii_ct=%s, pii_nonce=%s WHERE id=%s", (ct, nonce, i))


TAMPER = {
    "C1 sửa 1 bit bản mã": lambda a, b: (flip(a["pii_ct"]), a["pii_nonce"]),
    "C2 sửa 1 bit tag GCM": lambda a, b: (flip(a["pii_ct"], -1), a["pii_nonce"]),
    "C3 sửa 1 bit nonce": lambda a, b: (a["pii_ct"], flip(a["pii_nonce"])),
    "C4 tráo bản mã của doc 2 sang doc 1 (cùng tenant, cùng DEK, chỉ AAD phân biệt)": lambda a, b: (b["pii_ct"], b["pii_nonce"]),
}


@pytest.mark.parametrize("name", TAMPER)
def test_tampered_ciphertext(name):
    a = token("alice")
    assert call("GET", "/docs/1/pii", a).status_code == 200
    with db() as c, c.cursor() as cur:
        one, two = row(cur, 1), row(cur, 2)
        try:
            put(cur, 1, *TAMPER[name](one, two))
            r = call("GET", "/docs/1/pii", a)
        finally:
            put(cur, 1, one["pii_ct"], one["pii_nonce"])
    assert call("GET", "/docs/1/pii", a).status_code == 200
    rec(name[:2], name[3:], "từ chối, không trả bản rõ", f"{r.status_code} {r.json().get('error', '')}",
        r.status_code == 500 and "InvalidTag" in r.text and "CCCD" not in r.text)


def test_swap_dek_between_tenants():
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT tenant_id, dek_wrapped FROM tenant_deks")
        d = {x["tenant_id"]: x["dek_wrapped"] for x in cur.fetchall()}
        q = "UPDATE tenant_deks SET dek_wrapped=%s WHERE tenant_id='tenant-a'"
        try:
            cur.execute(q, (d["tenant-b"],))
            r = call("GET", "/docs/1/pii", token("alice"))
        finally:
            cur.execute(q, (d["tenant-a"],))
    rec("C5", "thay DEK của tenant A bằng DEK của tenant B", "từ chối", f"{r.status_code} {r.json().get('error', '')}",
        r.status_code == 500 and "InvalidTag" in r.text)


def test_stolen_database():
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT count(*) n, count(DISTINCT pii_nonce) u FROM documents")
        s = cur.fetchone()
        cur.execute("SELECT count(*) n FROM documents WHERE position('CCCD'::bytea IN pii_ct) > 0 OR documents::text LIKE '%%CCCD%%'")
        plain = cur.fetchone()["n"]
        cur.execute("SELECT count(*) n FROM tenant_deks WHERE dek_wrapped NOT LIKE 'vault:v%%'")
        raw = cur.fetchone()["n"]
    rec("C6", "đọc toàn bộ DB bằng superuser: tìm PII rõ, DEK rõ", "0 và 0", f"{plain} PII rõ, {raw} DEK rõ", plain == raw == 0)
    rec("C7", "nonce GCM trùng nhau", "0 trùng", f"{s['u']} nonce khác nhau / {s['n']} bản ghi", s["u"] == s["n"] >= 1000)


@pytest.mark.parametrize("i,host,port", [("C8", "kong", 8443), ("C9", "document-api", 8001), ("C10", "vault", 8200), ("C11", "opa", 8181)])
def test_tls_downgrade(i, host, port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), 5) as s, ctx.wrap_socket(s) as t:
            t.do_handshake()
            got = t.version()
    except (ssl.SSLError, OSError) as e:
        got = f"từ chối: {getattr(e, 'reason', None) or type(e).__name__}"
    rec(i, f"ép TLS 1.2 tới {host}:{port}", "bắt tay thất bại", got, got.startswith("từ chối"))


def test_pkce():
    try:
        kc.login("alice", send_challenge=False)
        got = "được chấp nhận"
    except RuntimeError as e:
        got = "từ chối" if "code_challenge" in str(e) else str(e)[:80]
    rec("C12", "đăng nhập không gửi code_challenge", "từ chối", got, got == "từ chối")


def test_refresh_reuse():
    rt = kc.login("alice")["refresh_token"]
    with kc.client() as c:
        s = [c.post(f"{kc.OIDC}/token", data={"grant_type": "refresh_token", "client_id": "web-app", "refresh_token": rt}).status_code
             for _ in range(2)]
    rec("C13", "dùng lại refresh token cũ", "lần 2 bị từ chối", f"{s[0]} rồi {s[1]}", s == [200, 400])


def test_exchange_wrong_audience():
    r = None
    try:
        r = probe("approval-api", op="exchange", token=token("alice", "docs"))
        got = "đổi được"
    except (RuntimeError, ValueError, IndexError) as e:
        got = "STS từ chối" if "STS từ chối" in str(e) else str(e)[-120:]
    rec("C14", "Approval API đổi token không phát cho nó (aud=document-api)", "STS từ chối", got, got == "STS từ chối")
