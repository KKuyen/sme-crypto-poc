"""A5 / L5: phát lại webhook hợp lệ, sửa body, timestamp cũ."""
import json
import time
import uuid

import pytest

from common_admin import db
from lib import call, record
from vault_admin import Admin
from webhook_receiver.main import signature

PATH = "/webhooks/partner"


def signed(ts=None, body=None):
    key = Admin()("GET", "secret/data/webhook/partner")["data"]["data"]["hmac_key"].encode()
    ev = f"ev-{uuid.uuid4()}"
    raw = json.dumps({"event_id": ev, "event": "document.signed", "tenant": "tenant-a", "doc_id": 1}).encode()
    ts, nonce = str(int(ts or time.time())), uuid.uuid4().hex
    return ev, raw, {"X-Timestamp": ts, "X-Nonce": nonce, "Content-Type": "application/json",
                     "X-Signature": signature(key, ts, nonce, "POST", PATH, raw)}


def processed(ev):
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM webhook_events WHERE event_id=%s", (ev,))
        return cur.fetchone()["n"]


def test_replay():
    ev, raw, h = signed()
    a = call("POST", PATH, content=raw, headers=h)
    b = call("POST", PATH, content=raw, headers=h)
    n = processed(ev)
    assert a.status_code == 200, a.text
    record("A5", "L5", "gửi lại webhook hợp lệ", f"POST {PATH} x2", "xử lý đúng 1 lần", n == 1, f"xử lý {n} lần",
           b.status_code, b.text[:120], b.cid)


def test_old_timestamp():
    ev, raw, h = signed(ts=time.time() - 3600)
    r = call("POST", PATH, content=raw, headers=h)
    record("A5", "L5", "timestamp cũ 1 giờ", f"POST {PATH}", "401", processed(ev) == 0, f"xử lý {processed(ev)} lần",
           r.status_code, r.text[:120], r.cid)


@pytest.mark.parametrize("part", ["body", "nonce"])
def test_tampered(part):
    ev, raw, h = signed()
    if part == "body":
        raw = raw.replace(b"document.signed", b"document.voided")
    else:
        h["X-Nonce"] = uuid.uuid4().hex
    r = call("POST", PATH, content=raw, headers=h)
    record("A5", "L5", f"sửa {part} (đối chứng: HMAC luôn bật)", f"POST {PATH}", "401", processed(ev) == 0,
           f"xử lý {processed(ev)} lần", r.status_code, r.text[:120], r.cid, baseline_secure=True)
