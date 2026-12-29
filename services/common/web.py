"""Khung chung cho các API: mã tương quan, ghi audit cho cả cho phép lẫn từ chối."""
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from . import audit
from .flags import on


def make_app(service: str) -> FastAPI:
    app = FastAPI(title=service, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def corr(request: Request, call_next):
        request.state.cid = request.headers.get("x-correlation-id") or str(uuid.uuid4())
        request.state.audit = {}
        resp = await call_next(request)
        resp.headers["X-Correlation-ID"] = request.state.cid
        if request.url.path != "/healthz":
            ev = {"correlation_id": request.state.cid, "action": f"{request.method} {request.url.path}",
                  "decision": "allow" if resp.status_code < 400 else "deny", "status": resp.status_code,
                  "peer": request.scope.get("peer"), **request.state.audit}
            if not on("LOG_REDACT"):
                ev["headers"] = dict(request.headers)  # log debug cả header: chỗ A7 bắt được token
            audit.log(service, **ev)
        return resp

    @app.exception_handler(HTTPException)
    async def err(request: Request, e: HTTPException):
        request.state.audit["reason"] = str(e.detail)
        return JSONResponse({"error": e.detail, "correlation_id": request.state.cid}, e.status_code, e.headers)

    @app.get("/healthz")
    def health():
        return {"ok": True}
    return app


def note(request: Request, claims: dict | None = None, **kw):
    if claims:
        kw |= {"sub": claims.get("sub"), "tenant": claims.get("tenant_id"), "acr": claims.get("acr"),
               "aud": claims.get("aud"), "scope": claims.get("scope"),
               "actor": (claims.get("act") or {}).get("sub")}
    request.state.audit.update(kw)
