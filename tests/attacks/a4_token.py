"""A4 / L4: token hết hạn, sai aud, bị sửa, alg=none, nhầm khóa HS256."""
import base64
import hashlib
import hmac
import json
import time

import pytest

import kc
from lib import call, record, token


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def forge(tok, head=None, sign=None, **claims):
    h, p, s = tok.split(".")
    pad = "=" * (-len(p) % 4)
    body = json.loads(base64.urlsafe_b64decode(p + pad)) | claims
    hd = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))) | (head or {})
    msg = f"{b64(json.dumps(hd).encode())}.{b64(json.dumps(body).encode())}"
    return f"{msg}.{sign(msg) if sign else s if head is None else ''}"


def expired():
    t = kc.short_lived("alice")
    time.sleep(3)
    return t


def hs256():
    with kc.client() as c:  # khóa công khai bị dùng nhầm làm khóa HMAC
        x = next(k for k in c.get(f"{kc.OIDC}/certs").json()["keys"] if k.get("alg") == "ES256")
    key = json.dumps(x).encode()
    return forge(token("alice"), {"alg": "HS256"},
                 lambda m: b64(hmac.new(key, m.encode(), hashlib.sha256).digest()))


CASES = {
    "hết hạn (exp)": expired,
    "sai aud (aud=approval-api)": lambda: token("alice", "approvals"),
    "sửa payload": lambda: forge(token("alice"), preferred_username="hacker"),
    "alg=none": lambda: forge(token("alice"), {"alg": "none"}),
    "HS256 ký bằng khóa công khai": hs256,
}


@pytest.mark.parametrize("case", CASES)
def test_bad_token(case):
    r = call("GET", "/docs/1", CASES[case]())
    layer = "Kong" if "error" not in r.json() and r.status_code == 401 else "Document API"
    record("A4", "L4", case, "GET /docs/1", "401", r.status_code == 401,
           f"chặn ở {layer}" if r.status_code == 401 else "được nhận", r.status_code, r.text[:120], r.cid)
