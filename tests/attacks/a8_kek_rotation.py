"""A8 / L11: xoay KEK rồi đọc lại toàn bộ 1 000 bản ghi bằng danh tính Document API."""
import json

from lib import ctr, docker, flags, record
from rotate_kek import rollback, rotate


def check():
    return json.loads(docker("exec", ctr("document-api"), "python", "-m", "document_api.main").splitlines()[-1])


def test_rotate():
    before = check()
    n = before["ok"]
    assert n >= 1000 and not before["bad"], before
    try:
        rot = rotate(flags()["KEY_VERSIONING"])
        after = check()
    finally:
        rollback()  # để môi trường dùng lại được; Vault vẫn giữ bản khóa cũ
    record("A8", "L11", "xoay KEK, đọc lại dữ liệu cũ", "rotate pii-kek", f"đọc được {n}/{n}", after["ok"] == n,
           f"đọc được {after['ok']}/{n}", "", f"kek {list(before['kek_versions'])}→{list(after['kek_versions'])} "
           f"rewrap={rot['rewrapped']} {after['errors'][:1]}")
