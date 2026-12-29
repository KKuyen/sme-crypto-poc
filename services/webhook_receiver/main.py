"""Webhook đối tác: HMAC-SHA-256 trên timestamp, nonce, method, path, SHA-256(body)."""
import hashlib
import hmac
import json
import os
import time

import httpx
from fastapi import HTTPException, Request
from psycopg_pool import ConnectionPool
from starlette.concurrency import run_in_threadpool

from common.flags import on
from common.web import make_app, note
from common.workload import VaultDown

DOC = ("https" if on("MTLS_INTERNAL") else "http") + "://document-api:8001"
WINDOW = 300


def signature(key: bytes, ts: str, nonce: str, method: str, path: str, body: bytes) -> str:
    # Ngăn các trường bằng "\n" để (ts, nonce) khác nhau không ghép ra cùng một chuỗi ký.
    msg = "\n".join([ts, nonce, method, path, hashlib.sha256(body).hexdigest()]).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def create(w):
    app = make_app("webhook-receiver")
    pool = ConnectionPool(os.environ["DB_DSN"], min_size=1, max_size=5, open=True)

    def handle(request, body, ts, nonce, sig):
        try:
            key = w.vault.call("GET", "secret/data/webhook/partner")["data"]["data"]["hmac_key"].encode()
        except VaultDown:
            raise HTTPException(503, "Không lấy được khóa HMAC")
        protect = on("WEBHOOK_REPLAY_PROTECT")
        if protect:
            try:
                fresh = abs(time.time() - int(ts)) <= WINDOW
            except ValueError:
                fresh = False
            if not fresh or not nonce:
                raise HTTPException(401, "webhook: timestamp ngoài cửa sổ ±300 s")
        if not hmac.compare_digest(signature(key, ts, nonce, request.method, request.url.path, body).encode(),
                                   sig.encode()):
            raise HTTPException(401, "webhook: chữ ký sai")
        try:
            ev = json.loads(body)
            doc_id, tenant, event_id = int(ev["doc_id"]), str(ev["tenant"]), str(ev["event_id"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, "Body không đúng định dạng")
        note(request, resource=f"event:{event_id}", tenant=tenant)
        try:
            r = w.client().get(f"{DOC}/internal/docs/{doc_id}/exists", params={"tenant": tenant},
                               headers={"X-Correlation-ID": request.state.cid})
            r.raise_for_status()
        except httpx.HTTPError as e:
            raise HTTPException(502, f"Không gọi được Document API: {type(e).__name__}")
        if not r.json()["exists"]:
            raise HTTPException(404, "Không có tài liệu")
        with pool.connection() as conn, conn.cursor() as cur:
            if protect:
                cur.execute("DELETE FROM webhook_nonces WHERE seen_at < now() - interval '15 minutes'")
                cur.execute("INSERT INTO webhook_nonces(nonce) VALUES (%s) ON CONFLICT DO NOTHING", (nonce,))
                if cur.rowcount == 0:
                    raise HTTPException(409, "webhook: replay, nonce đã dùng")
                cur.execute("INSERT INTO webhook_idempotency(event_id) VALUES (%s) ON CONFLICT DO NOTHING", (event_id,))
                if cur.rowcount == 0:
                    return {"status": "duplicate"}
            cur.execute("INSERT INTO webhook_events(event_id, doc_id) VALUES (%s, %s)", (event_id, doc_id))
        return {"status": "processed"}

    @app.post("/webhooks/partner")
    async def partner(request: Request):
        h = request.headers
        return await run_in_threadpool(handle, request, await request.body(), h.get("x-timestamp", ""),
                                       h.get("x-nonce", ""), h.get("x-signature", ""))
    return app
