"""Approval API: duyệt tài liệu thay mặt người dùng, gọi Document API bằng token đã đổi (RFC 8693)."""
import os

import httpx
from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

from common import opa, tokens
from common.flags import on
from common.web import make_app, note

DOC = ("https" if on("MTLS_INTERNAL") else "http") + "://document-api:8001"
MOVES = {"submit": (("Draft", "Rejected"), "Submitted"), "approve": (("Submitted",), "Approved"),
         "reject": (("Submitted",), "Rejected"), "reopen": (None, "Draft")}


class Note(BaseModel):
    note: str = Field("", max_length=500)


def exchange(client: httpx.Client, user_token: str) -> str:
    """Đổi token: giữ sub của người dùng, aud=document-api, scope hẹp, act + cnf do Keycloak đặt.
    Approval API xác thực với Keycloak bằng cert workload (tls_client_auth), không có client secret."""
    try:
        r = client.post(f"{tokens.REALM_URL}/protocol/openid-connect/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "client_id": "approval-api",
            "subject_token": user_token, "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": "document-api", "scope": "doc:update-state"})
    except httpx.TransportError as e:
        raise HTTPException(503, f"STS không sẵn sàng: {type(e).__name__}")
    if r.status_code >= 500:
        raise HTTPException(503, "STS lỗi")
    if r.status_code != 200:
        raise HTTPException(401, "STS từ chối đổi token")
    return r.json()["access_token"]


def create(w):
    app, jwks = make_app("approval-api"), tokens.Jwks(w)

    def call(client, token, request, method, path, **kw):
        try:
            r = client.request(method, DOC + path, headers={
                "Authorization": f"Bearer {token}", "X-Correlation-ID": request.state.cid}, **kw)
        except httpx.TransportError as e:
            raise HTTPException(502, f"Không gọi được Document API: {type(e).__name__}")
        if r.status_code >= 400:
            raise HTTPException(r.status_code, f"Document API: {r.json().get('error')}")
        return r.json()

    def act(action, doc_id, request, body=None):
        c = tokens.verify(request, "approval-api", jwks)
        note(request, c, resource=f"doc:{doc_id}")
        s = tokens.subject(c)
        client = w.client()
        if action == "reopen" and on("REQUIRE_STEP_UP") and s["acr"] != "mfa":
            raise HTTPException(401, "Tác vụ quản trị cần step-up MFA", {   # RFC 9470
                "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="mfa"'})
        # Baseline: chuyển nguyên token người dùng (aud=approval-api) xuống Document API.
        token = exchange(client, c["_token"]) if on("TOKEN_EXCHANGE") else c["_token"]
        d = call(client, token, request, "GET", f"/internal/docs/{doc_id}/meta")
        if on("CHECK_FUNCTION_ROLE"):
            r = opa.decide(w, "approval", s, action, {
                "type": "document", "owner": d["owner_sub"], "tenant": d["tenant_id"], "state": d["state"]})
            note(request, policy_version=r["policy_version"])
            if not r["allow"]:
                raise HTTPException(403, "Chính sách từ chối: " + ",".join(r["reasons"]))
        old, new = MOVES[action]
        if old and d["state"] not in old:
            raise HTTPException(409, f"Tài liệu đang ở {d['state']}, cần {' hoặc '.join(old)}")
        return call(client, token, request, "PATCH", f"/internal/docs/{doc_id}/state",
                    json={"expected": d["state"], "new": new, "note": body.note if body else ""})

    @app.post("/approvals/{doc_id}/submit")
    def submit(doc_id: int, request: Request, body: Note | None = None):
        return act("submit", doc_id, request, body)

    @app.post("/approvals/{doc_id}/approve")
    def approve(doc_id: int, request: Request, body: Note | None = None):
        return act("approve", doc_id, request, body)

    @app.post("/approvals/{doc_id}/reject")
    def reject(doc_id: int, request: Request, body: Note | None = None):
        return act("reject", doc_id, request, body)

    @app.post("/approvals/{doc_id}/reopen")
    def reopen(doc_id: int, request: Request, body: Note | None = None):
        """Tác vụ quản trị (F5): admin mở lại tài liệu, cần acr=mfa."""
        return act("reopen", doc_id, request, body)
    return app
