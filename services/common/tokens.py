"""TokenValid và AudienceOK ở backend: ES256 allow-list, iss, aud, exp, cnf.x5t#S256 (RFC 8705)."""
import base64
import hashlib
import json
import os
import threading
import time

import jwt
from fastapi import HTTPException

from .flags import on

ISSUER = os.environ.get("ISSUER", "http://localhost:8080/realms/sme")
REALM_URL = os.environ.get("REALM_URL", "https://keycloak:8443/realms/sme")


class Jwks:
    def __init__(self, workload):
        self.w, self.keys, self._at, self._lock = workload, {}, 0.0, threading.Lock()

    def _load(self):
        r = self.w.client().get(f"{REALM_URL}/protocol/openid-connect/certs")
        r.raise_for_status()
        self.keys = {k["kid"]: jwt.PyJWK(k).key for k in r.json()["keys"]
                     if k.get("use") == "sig" and k.get("alg") == "ES256"}
        self._at = time.time()

    def get(self, kid):
        with self._lock:
            # JWKS_OVERLAP: gặp kid lạ thì tải lại (tối đa 3 s một lần); tắt thì chỉ tải một lần.
            if not self.keys or (kid not in self.keys and on("JWKS_OVERLAP") and time.time() - self._at > 3):
                self._load()
        return self.keys.get(kid)


def thumbprint(der: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()


def unverified_claims(token):
    try:
        p = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:
        raise HTTPException(401, "Token không đọc được")


def verify(request, audience: str, jwks: Jwks) -> dict:
    h = request.headers.get("authorization", "")
    if not h.lower().startswith("bearer "):
        raise HTTPException(401, "Thiếu token")
    token = h[7:].strip()
    if not on("VERIFY_JWT_BACKEND"):
        claims = unverified_claims(token)  # baseline: tin rằng "Gateway đã kiểm rồi"
    else:
        try:
            head = jwt.get_unverified_header(token)
            if head.get("alg") != "ES256":
                raise jwt.InvalidAlgorithmError("alg không thuộc allow-list")
            key = jwks.get(head.get("kid"))
            if key is None:
                raise jwt.InvalidKeyError("kid không có trong JWKS")
            claims = jwt.decode(token, key, algorithms=["ES256"], audience=audience, issuer=ISSUER,
                                options={"require": ["exp", "iat", "aud", "iss", "sub"]})
        except jwt.PyJWTError as e:
            raise HTTPException(401, f"Token bị từ chối: {type(e).__name__}")
        except Exception as e:
            raise HTTPException(503, f"Không kiểm được token: {type(e).__name__}")
    if on("CERT_BOUND_TOKEN"):
        cnf = (claims.get("cnf") or {}).get("x5t#S256")
        # Token phát cho workload (azp=approval-api) bắt buộc phải gắn cert.
        if cnf or claims.get("azp") == "approval-api":
            der = request.scope.get("client_cert_der")
            if not cnf or not der or thumbprint(der) != cnf:
                raise HTTPException(401, "Token gắn chứng thư khác với cert mTLS đang kết nối")
    claims["_token"] = token
    return claims


def subject(c: dict) -> dict:
    return {"sub": c.get("sub"), "roles": c.get("roles") or [], "tenant": c.get("tenant_id"),
            "acr": c.get("acr"), "actor": (c.get("act") or {}).get("sub"),
            "scope": (c.get("scope") or "").split()}
