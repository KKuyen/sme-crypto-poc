"""A13 / R9: spam endpoint đắt, dò mật khẩu."""
import collections
import time

import kc
from common_admin import Keycloak
from gen_realm import uid
from lib import call, record, token, wait_alert


def test_spam():
    a, t0 = token("alice"), time.time()
    c = collections.Counter(call("GET", "/docs/1/pii", a, patient=False).status_code for _ in range(100))
    record("A13", "", "spam 100 lần endpoint PII", "GET /docs/1/pii x100", "có 429", c[429] > 0, str(dict(c)), max(c),
           mttd=wait_alert("R6", t0) if c[429] else "")


def test_password_guessing():
    user = "user-c10"
    with kc.client() as c:
        def grant(pw):
            return c.post(f"{kc.OIDC}/token", data={"grant_type": "password", "client_id": "test-harness",
                                                    "username": user, "password": pw}).status_code
        for i in range(12):
            grant(f"sai-{i}")
        s = grant(kc.PASSWORD)
    Keycloak()("DELETE", f"/attack-detection/brute-force/users/{uid(user)}")
    record("A13", "", "dò mật khẩu 12 lần rồi thử mật khẩu đúng", "POST /token", "tài khoản bị khóa tạm", s != 200,
           "không khóa" if s == 200 else "đã khóa tạm", s)
