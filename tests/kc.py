"""Client OIDC cho test: Authorization Code + PKCE S256 chạy thật qua form Keycloak."""
import base64
import hashlib
import hmac
import html
import os
import re
import secrets
import struct
import time
from urllib.parse import parse_qs, urlparse

import httpx

PUBLIC = "http://localhost:8080"
# Trong container, localhost:8080 không phải Keycloak nên đổi đích kết nối, giữ nguyên Host.
CONNECT = os.environ.get("KC_CONNECT", "http://keycloak:8080")
REDIRECT = "http://localhost:8088/callback"
# Tài khoản mẫu của lab: giá trị nằm trong .env (scripts/env.sh sinh), không nằm trong mã nguồn.
PASSWORD = os.environ["LAB_PASSWORD"]
TOTP_SECRET = os.environ["LAB_TOTP_SECRET"].encode()
OIDC = "/realms/sme/protocol/openid-connect"


def totp(t=None):
    c = int((t or time.time()) // 30)
    d = hmac.new(TOTP_SECRET, struct.pack(">Q", c), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def client():
    return httpx.Client(base_url=CONNECT, headers={"Host": "localhost:8080"}, timeout=20)


def _form_action(page):
    m = re.search(r'<form[^>]*action="([^"]+)"', page)
    if not m:
        raise RuntimeError("Không thấy form đăng nhập: " + re.sub(r"<[^>]+>|\s+", " ", page)[:300])
    return html.unescape(m.group(1)).replace(PUBLIC, "")


def login(username, scope="docs", acr=None, password=PASSWORD, verifier=None, send_challenge=True):
    """Trả về dict token. acr='mfa' để làm step-up (hỏi thêm OTP)."""
    verifier = verifier or secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = {"client_id": "web-app", "response_type": "code", "redirect_uri": REDIRECT,
         "scope": f"openid {scope}", "state": secrets.token_urlsafe(8)}
    if send_challenge:
        q |= {"code_challenge": challenge, "code_challenge_method": "S256"}
    if acr:
        q["acr_values"] = acr
    with client() as c:
        # Cookie của Keycloak gắn với localhost; httpx lưu theo host kết nối nên tự mang theo.
        jar = {}

        def go(method, url, **kw):
            r = c.request(method, url, headers={"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}, **kw)
            for h in r.headers.get_list("set-cookie"):
                k, v = h.split(";", 1)[0].split("=", 1)
                jar[k] = v
            return r
        r = go("GET", f"{OIDC}/auth", params=q)
        for _ in range(3):
            if r.status_code in (302, 303):
                break
            if 'name="otp"' in r.text:
                r = go("POST", _form_action(r.text), data={"otp": totp()})
            else:
                r = go("POST", _form_action(r.text), data={"username": username, "password": password})
        loc = r.headers.get("location", "")
        p = parse_qs(urlparse(loc).query)
        if "code" not in p:
            raise RuntimeError(f"Đăng nhập không ra code: {r.status_code} {loc[:200]}")
        r = c.post(f"{OIDC}/token", data={"grant_type": "authorization_code", "client_id": "web-app",
                                          "code": p["code"][0], "redirect_uri": REDIRECT,
                                          "code_verifier": verifier})
        r.raise_for_status()
        return r.json()


def short_lived(username, scope="docs"):
    """Token thật do Keycloak ký nhưng chỉ sống 2 s (client test-harness, chỉ lab)."""
    with client() as c:
        r = c.post(f"{OIDC}/token", data={"grant_type": "password", "client_id": "test-harness",
                                          "username": username, "password": PASSWORD, "scope": f"openid {scope}"})
        r.raise_for_status()
        return r.json()["access_token"]
