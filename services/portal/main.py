"""Ứng dụng quản lý tài liệu, kiểu Backend-for-Frontend.

Token nằm ở máy chủ này; trình duyệt chỉ có cookie phiên HttpOnly. Portal không tự quyết định quyền:
mọi yêu cầu đi qua Kong tới API bằng token của chính người dùng, đúng nơi nhận (aud) cho từng API.
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import ssl
import time
from urllib.parse import urlencode

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

BASE = "http://localhost:8090"
KC_PUBLIC = "http://localhost:8080/realms/sme/protocol/openid-connect"
KC = "https://keycloak:8443/realms/sme/protocol/openid-connect"
KONG = "https://kong:8443"
CLIENT = "docs-portal"
HERE = os.path.dirname(os.path.abspath(__file__))
IDLE, MAX_AGE, MAX_BODY = 30 * 60, 8 * 3600, 10 * 1024 * 1024 + 4096
PATHS = re.compile(r"(docs(/\d{1,9}(/(pii|file|history))?)?|approvals/\d{1,9}/(submit|approve|reject|reopen))")
FORWARD = ("content-type", "content-disposition", "x-correlation-id", "x-content-type-options")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
http = httpx.AsyncClient(verify=ssl.create_default_context(cafile="/pki/ca.pem"), timeout=30)
sessions, pending = {}, {}


class Expired(Exception):
    pass


@app.exception_handler(Expired)
async def expired(req, e):
    return JSONResponse({"error": "Phiên đăng nhập đã hết hạn"}, 401)


@app.middleware("http")
async def guard(req: Request, nxt):
    if req.headers.get("host") not in ("localhost:8090", "portal:8090"):
        return JSONResponse({"error": "host lạ"}, 403)
    # Chống CSRF: trang khác không gắn được header này nếu không qua CORS, mà portal không bật CORS.
    if req.method not in ("GET", "HEAD") and req.headers.get("x-app") != "1":
        return JSONResponse({"error": "thiếu X-App"}, 403)
    r = await nxt(req)
    r.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Cache-Control"] = "no-store"
    return r


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def claims(token):
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def sweep():
    now = time.time()
    for k in [k for k, s in sessions.items() if now - s["seen"] > IDLE or now - s["born"] > MAX_AGE]:
        del sessions[k]
    for k in [k for k, p in pending.items() if now - p["at"] > 600]:
        del pending[k]


def current(req):
    sweep()
    s = sessions.get(req.cookies.get("sid", ""))
    if not s:
        raise Expired
    s["seen"] = time.time()
    return s


async def access(s, scope):
    """Token hẹp cho đúng một API. Refresh token chỉ dùng được một lần nên phải khóa theo phiên."""
    async with s["lock"]:
        t = s["tokens"].get(scope)
        if t and t[1] - time.time() > 15:
            return t[0]
        r = await http.post(f"{KC}/token", data={"grant_type": "refresh_token", "client_id": CLIENT,
                                                 "refresh_token": s["refresh"], "scope": f"openid {scope}"})
        if r.status_code != 200:
            for k in [k for k, v in sessions.items() if v is s]:
                del sessions[k]
            raise Expired
        j = r.json()
        s["refresh"], s["id_token"] = j["refresh_token"], j.get("id_token", s["id_token"])
        c = claims(j["access_token"])
        s["tokens"][scope] = (j["access_token"], c["exp"])
        s["claims"] = c
        return j["access_token"]


@app.get("/login")
async def login(next: str = "/", mfa: int = 0, u: int = 0):
    sweep()
    if len(pending) > 1000:
        return JSONResponse({"error": "Quá nhiều lượt đăng nhập đang chờ"}, 503)
    state, verifier, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(48), secrets.token_urlsafe(16)
    pending[state] = {"v": verifier, "nonce": nonce, "at": time.time(),
                      "next": next if re.fullmatch(r"/[\w/-]*", next) and not next.startswith("//") else "/"}
    q = {"client_id": CLIENT, "response_type": "code", "redirect_uri": f"{BASE}/callback", "scope": "openid docs approvals",
         "state": state, "nonce": nonce, "code_challenge_method": "S256",
         "code_challenge": b64(hashlib.sha256(verifier.encode()).digest())}
    if mfa:
        q["acr_values"] = "mfa"
    r = RedirectResponse(f"{KC_PUBLIC}/auth?{urlencode(q)}", 303)
    r.set_cookie("login", state, max_age=600, httponly=True, samesite="lax", path="/callback")
    return r


@app.get("/callback")
async def callback(req: Request, code: str = "", state: str = ""):
    p = pending.pop(state, None)
    if not p or not code or not secrets.compare_digest(req.cookies.get("login", ""), state):
        return RedirectResponse("/?loi=dang-nhap", 303)
    r = await http.post(f"{KC}/token", data={"grant_type": "authorization_code", "client_id": CLIENT, "code": code,
                                             "redirect_uri": f"{BASE}/callback", "code_verifier": p["v"]})
    if r.status_code != 200:
        return RedirectResponse("/?loi=dang-nhap", 303)
    j = r.json()
    if claims(j["id_token"]).get("nonce") != p["nonce"]:
        return RedirectResponse("/?loi=dang-nhap", 303)
    sessions.pop(req.cookies.get("sid", ""), None)
    sid, now = secrets.token_urlsafe(32), time.time()
    # Token đầu tiên có cả hai aud nên bỏ, chỉ giữ refresh token để xin token hẹp.
    sessions[sid] = {"refresh": j["refresh_token"], "id_token": j["id_token"], "tokens": {}, "claims": claims(j["access_token"]),
                     "born": now, "seen": now, "lock": asyncio.Lock()}
    out = RedirectResponse(p["next"], 303)
    out.set_cookie("sid", sid, httponly=True, samesite="lax", path="/")
    out.delete_cookie("login", path="/callback")
    return out


@app.post("/logout")
async def logout(req: Request):
    s = sessions.pop(req.cookies.get("sid", ""), None)
    q = {"client_id": CLIENT, "post_logout_redirect_uri": f"{BASE}/"} | ({"id_token_hint": s["id_token"]} if s else {})
    r = JSONResponse({"url": f"{KC_PUBLIC}/logout?{urlencode(q)}"})
    r.delete_cookie("sid", path="/")
    return r


@app.get("/api/me")
async def me(req: Request):
    c = current(req)["claims"]
    return {"sub": c["sub"], "name": c.get("preferred_username"), "tenant": c.get("tenant_id"), "roles": c.get("roles") or [], "acr": c.get("acr")}


@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def proxy(path: str, req: Request):
    s = current(req)
    if not PATHS.fullmatch(path):
        return JSONResponse({"error": "Không có đường dẫn này"}, 404)
    body = bytearray()
    async for part in req.stream():
        body += part
        if len(body) > MAX_BODY:
            return JSONResponse({"error": "Tệp lớn hơn 10 MB"}, 413)
    token = await access(s, path.split("/")[0])
    h = {k: req.headers[k] for k in ("content-type", "x-filename") if k in req.headers}
    try:
        r = await http.request(req.method, f"{KONG}/{path}", params=req.query_params, content=bytes(body),
                               headers={**h, "Authorization": f"Bearer {token}"})
    except httpx.TransportError:
        return JSONResponse({"error": "Hệ thống đang khởi động lại, thử lại sau vài giây"}, 502)
    out = {k: r.headers[k] for k in FORWARD if k in r.headers}
    if "insufficient_user_authentication" in r.headers.get("www-authenticate", ""):
        out["X-Step-Up"] = "mfa"
    return Response(r.content, r.status_code, out)


app.mount("/static", StaticFiles(directory=f"{HERE}/static"))


@app.get("/healthz")
async def health():
    return {"ok": True}


@app.get("/")
@app.get("/new")
@app.get("/review")
@app.get("/docs/{doc_id}")
@app.get("/docs/{doc_id}/edit")
async def page(doc_id: int = 0):
    return FileResponse(f"{HERE}/static/index.html")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8090, log_level="warning", access_log=False)
