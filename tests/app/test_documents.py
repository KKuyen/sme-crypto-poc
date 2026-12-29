"""Ứng dụng quản lý tài liệu: vòng đời, tệp mã hóa, quyền. Chạy ở mitigated. Kết quả: results/app_tests.csv"""
import csv
import os

import httpx
import pytest

from common_admin import db
from lib import ROOT, call, token

CSV = f"{ROOT}/results/app_tests.csv"
if os.path.exists(CSV):
    os.remove(CSV)
PDF = b"%PDF-1.7\n" + b"noi dung hop dong bi mat " * 400


def rec(i, case, expected, observed, ok):
    new = not os.path.exists(CSV)
    with open(CSV, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["id", "case", "expected", "observed", "passed"])
        w.writerow([i, case, expected, observed, ok])
    assert ok, f"{case}: {observed}"


def up(i, tok, data=PDF, name="hop-dong.pdf"):
    return call("PUT", f"/docs/{i}/file", tok, content=data, headers={"X-Filename": name})


@pytest.fixture
def doc():
    a = token("alice")
    i = call("POST", "/docs", a, json={"title": "Kiểm thử tự động", "pii": "CCCD thử 123"}).json()["id"]
    assert up(i, a).status_code == 200
    yield i
    with db() as c, c.cursor() as cur:  # chỉ dọn tài liệu do chính test này tạo
        cur.execute("DELETE FROM document_events WHERE doc_id=%s", (i,))
        cur.execute("DELETE FROM documents WHERE id=%s", (i,))


def appr(i, action, user, note=""):
    return call("POST", f"/approvals/{i}/{action}", token(user, "approvals"), json={"note": note}).status_code


def test_roundtrip(doc):
    a = token("alice")
    ok = call("GET", f"/docs/{doc}/file", a).content == PDF and call("GET", f"/docs/{doc}/pii", a).json()["pii"] == "CCCD thử 123"
    rec("D1", "tạo tài liệu, tải tệp lên rồi tải về", "giống hệt bản gốc", "giống hệt" if ok else "khác", ok)


def test_encrypted_at_rest(doc):
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT f.ct, d.pii_ct FROM document_files f JOIN documents d ON d.id=f.doc_id WHERE d.id=%s", (doc,))
        r = cur.fetchone()
    ok = b"hop dong" not in r["ct"] and b"%PDF" not in r["ct"] and b"CCCD" not in r["pii_ct"]
    rec("D2", "đọc thẳng tệp và PII trong DB", "chỉ thấy bản mã", "chỉ thấy bản mã" if ok else "thấy bản rõ", ok)


def test_tampered_file(doc):
    a = token("alice")
    with db() as c, c.cursor() as cur:
        cur.execute("UPDATE document_files SET ct=set_byte(ct, 100, get_byte(ct, 100) # 1) WHERE doc_id=%s", (doc,))
    r = call("GET", f"/docs/{doc}/file", a)
    rec("D3", "sửa 1 bit tệp trong DB rồi tải về", "từ chối", f"{r.status_code} {r.json()['error']}", r.status_code == 500 and "InvalidTag" in r.text)


def test_other_people(doc):
    got = {u: [call("GET", f"/docs/{doc}{p}", token(u)).status_code for p in ("", "/file", "/pii", "/history")]
           for u in ("bob", "binh-manager", "user-a01", "partner-a1", "an-admin")}
    rec("D4", "tenant khác, đồng nghiệp, đối tác, quản trị mở bản nháp", "403 mọi đường", str(got), all(s == 403 for v in got.values() for s in v))


def test_workflow(doc):
    s = [appr(doc, "approve", "mai-manager"), appr(doc, "submit", "alice"), appr(doc, "approve", "alice"),
         appr(doc, "reject", "mai-manager", "thiếu ngày"), appr(doc, "submit", "alice"), appr(doc, "approve", "mai-manager")]
    rec("D5", "duyệt nháp / gửi / tự duyệt / từ chối / gửi lại / duyệt", "403 200 403 200 200 200", " ".join(map(str, s)), s == [403, 200, 403, 200, 200, 200])
    a = token("alice")
    e = [call("PUT", f"/docs/{doc}", a, json={"title": "x"}).status_code, up(doc, a).status_code, call("DELETE", f"/docs/{doc}", a).status_code]
    rec("D6", "sửa tên, thay tệp, xóa tài liệu đã duyệt", "409 409 403", " ".join(map(str, e)), e == [409, 409, 403])
    p = [call("GET", f"/docs/{doc}{x}", token("partner-a1")).status_code for x in ("", "/file", "/pii")]
    h = [x["action"] for x in call("GET", f"/docs/{doc}/history", a).json()["items"]]
    assert p == [200, 200, 403] and h == ["file_downloaded", "approved", "submitted", "rejected", "submitted", "file_uploaded", "created"], (p, h)


def test_bad_uploads(doc):
    a = token("alice")
    s = [up(doc, a, b"MZ\x90 virus").status_code, up(doc, a, PDF, "a.exe").status_code, up(doc, a, b"%PDF-" + b"0" * (10 * 1024 * 1024)).status_code]
    rec("D7", "exe đổi tên thành pdf / đuôi .exe / quá 10 MB", "415 415 413", " ".join(map(str, s)), s == [415, 415, 413])


def test_history_append_only():
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT has_table_privilege('app_rls','document_events','UPDATE') u, has_table_privilege('app_rls','document_events','DELETE') d")
        r = cur.fetchone()
    rec("D8", "ứng dụng sửa hoặc xóa lịch sử", "không có quyền", str(r), not r["u"] and not r["d"])


def test_portal_guards():
    with httpx.Client(base_url="http://portal:8090", timeout=10) as c:
        s = [c.get("/api/docs").status_code, c.post("/logout").status_code, c.get("/", headers={"Host": "evil.test"}).status_code]
        n = c.get("/callback?code=x&state=gia-mao").headers["location"]
    rec("D9", "portal: chưa đăng nhập / thiếu header chống CSRF / Host lạ / state giả", "401 403 403, không tạo phiên", f"{s} {n}", s == [401, 403, 403] and "loi" in n)
