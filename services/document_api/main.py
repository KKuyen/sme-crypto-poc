"""Document API: tài liệu đa tenant, PII mã hóa AES-256-GCM với DEK theo tenant do Vault bọc."""
import base64
import os
import re
import time
from urllib.parse import quote, unquote

import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, Request, Response
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from common import opa, tokens
from common.flags import on
from common.web import make_app, note
from common.workload import VaultDenied, VaultDown

KEK = "pii-kek"
COLS = "id, tenant_id, owner_sub, title, state, key_version"
MORE = ", owner_name, created_at, updated_at, file_name, file_size"
EDITABLE = ("Draft", "Rejected")  # đã gửi hoặc đã duyệt thì không ai sửa được nội dung
MAX_FILE = 10 * 1024 * 1024
MAGIC = {"pdf": b"%PDF-", "docx": b"PK\x03\x04", "xlsx": b"PK\x03\x04", "png": b"\x89PNG\r\n", "jpg": b"\xff\xd8\xff",
         "jpeg": b"\xff\xd8\xff"}
EVENTS = {"Submitted": "submitted", "Approved": "approved", "Rejected": "rejected", "Draft": "reopened"}


def file_aad(tenant, doc_id, key_version) -> bytes:
    """Khác AAD của PII nên không thể tráo bản mã tệp với bản mã PII của cùng tài liệu."""
    return f"{tenant}|{doc_id}|{key_version}|file".encode()


def aad(tenant, doc_id, key_version) -> bytes:
    return f"{tenant}|{doc_id}|{key_version}".encode()


class Deks:
    """Mở bọc DEK qua Vault. DEK_CACHE_TTL=0: hỏi Vault mỗi lần (thu hồi quyền có hiệu lực ngay)."""

    def __init__(self, workload):
        self.w, self.cache = workload, {}
        self.ttl = float(os.environ.get("DEK_CACHE_TTL", "0"))

    def unwrap(self, wrapped: str) -> bytes:
        hit = self.cache.get(wrapped)
        if hit and time.time() - hit[1] < self.ttl:
            return hit[0]
        try:
            d = self.w.vault.call("POST", f"transit/decrypt/{KEK}", {"ciphertext": wrapped})
        except VaultDown:
            if hit and not on("FAIL_CLOSED_PII"):
                return hit[0]  # baseline: KMS hỏng vẫn dùng DEK cũ trong RAM (fail-open)
            raise
        dek = base64.b64decode(d["data"]["plaintext"])
        if self.ttl or not on("FAIL_CLOSED_PII"):
            self.cache[wrapped] = (dek, time.time())
        return dek


def dek_row(cur, tenant, key_version):
    if on("KEY_VERSIONING"):
        cur.execute("SELECT dek_wrapped FROM tenant_deks WHERE tenant_id=%s AND key_version=%s", (tenant, key_version))
    else:
        cur.execute("SELECT dek_wrapped FROM tenant_deks WHERE tenant_id=%s ORDER BY key_version DESC LIMIT 1", (tenant,))
    return cur.fetchone()["dek_wrapped"]


def dsn():
    # Baseline nối bằng superuser nên RLS không có tác dụng (lỗi cấu hình thật).
    return os.environ["DB_DSN_RLS" if on("USE_RLS") else "DB_DSN_SUPER"]


def make_pool():
    return ConnectionPool(dsn(), min_size=2, max_size=20, open=True,
                          kwargs={"row_factory": dict_row})


class Edit(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    pii: str | None = Field(None, max_length=2000)


class New(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    pii: str = Field("", max_length=2000)


async def upload(request: Request) -> bytes:
    data = bytearray()
    async for part in request.stream():
        data += part
        if len(data) > MAX_FILE:
            raise HTTPException(413, "Tệp lớn hơn 10 MB")
    return bytes(data)


class State(BaseModel):
    expected: str
    new: str
    note: str = Field("", max_length=500)


def create(w):
    app, pool = make_app("document-api"), make_pool()
    jwks, deks = tokens.Jwks(w), Deks(w)

    def auth(request, internal=False):
        c = tokens.verify(request, "document-api", jwks)
        note(request, c)
        if internal and on("TOKEN_EXCHANGE"):
            s = tokens.subject(c)
            if s["actor"] != "approval-api" or "doc:update-state" not in s["scope"]:
                raise HTTPException(403, "Cần token đã đổi: act=approval-api, scope=doc:update-state")
        return c

    def tx(cur, claims):
        if on("USE_RLS"):  # set_config(..., true) = SET LOCAL: chỉ có hiệu lực trong giao dịch này
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (claims.get("tenant_id") or "",))

    def load(cur, request, claims, doc_id, action, extra=""):
        """Object/TenantAllow + PolicyAllow. Không thấy và không được phép đều trả 403 để khỏi lộ id."""
        note(request, resource=f"doc:{doc_id}")
        tx(cur, claims)
        cur.execute(f"SELECT {COLS}{extra} FROM documents WHERE id=%s", (doc_id,))
        d = cur.fetchone()
        if d is None or (on("CHECK_TENANT") and d["tenant_id"] != claims.get("tenant_id")):
            raise HTTPException(403, "Không có quyền trên tài liệu này")
        if on("CHECK_OWNERSHIP"):
            res = {"type": "document", "owner": d["owner_sub"], "tenant": d["tenant_id"], "state": d["state"]}
            r = opa.decide(w, "document", tokens.subject(claims), action, res)
            note(request, policy_version=r["policy_version"])
            if not r["allow"]:
                raise HTTPException(403, "Chính sách từ chối: " + ",".join(r["reasons"]))
        return d

    def cipher(request, wrapped, key_version):
        note(request, key_version=f"dek{key_version}/kek{wrapped.split(':')[1]}")
        try:
            return AESGCM(deks.unwrap(wrapped))
        except VaultDown:
            raise HTTPException(503, "KMS không sẵn sàng, từ chối xử lý dữ liệu mã hóa")
        except VaultDenied as e:
            raise HTTPException(500, f"Không giải mã được: {type(e).__name__}")

    def newest(cur, request, tenant):
        """DEK mới nhất của tenant, dùng cho mọi lần mã hóa mới."""
        cur.execute("SELECT key_version, dek_wrapped FROM tenant_deks WHERE tenant_id=%s ORDER BY key_version DESC LIMIT 1", (tenant,))
        k = cur.fetchone()
        if k is None:
            raise HTTPException(403, "Tenant chưa được cấp khóa")
        return k["key_version"], cipher(request, k["dek_wrapped"], k["key_version"])

    def event(cur, c, doc_id, tenant, action, detail=""):
        cur.execute("INSERT INTO document_events (doc_id, tenant_id, actor_sub, actor_name, action, detail) "
                    "VALUES (%s,%s,%s,%s,%s,%s)", (doc_id, tenant, c["sub"], c.get("preferred_username"), action, detail))

    def locked():
        raise HTTPException(409, "Chỉ sửa được tài liệu ở trạng thái Nháp hoặc Bị từ chối")

    @app.post("/docs", status_code=201)
    def new_doc(body: New, request: Request):
        c = auth(request)
        tenant = c.get("tenant_id")
        if on("CHECK_OWNERSHIP"):
            r = opa.decide(w, "document", tokens.subject(c), "create", {"type": "document", "owner": c["sub"], "tenant": tenant, "state": "Draft"})
            note(request, policy_version=r["policy_version"])
            if not r["allow"]:
                raise HTTPException(403, "Chính sách từ chối: " + ",".join(r["reasons"]))
        with pool.connection() as conn, conn.cursor() as cur:
            tx(cur, c)
            cur.execute("SELECT nextval('documents_id_seq')::int AS id")
            i = cur.fetchone()["id"]
            note(request, resource=f"doc:{i}")
            kv, key = newest(cur, request, tenant)
            nonce = os.urandom(12)
            cur.execute("INSERT INTO documents (id, tenant_id, owner_sub, owner_name, title, state, pii_ct, pii_nonce, key_version, created_at, updated_at) "
                        f"VALUES (%s,%s,%s,%s,%s,'Draft',%s,%s,%s,now(),now()) RETURNING {COLS}{MORE}",
                        (i, tenant, c["sub"], c.get("preferred_username"), body.title.strip() or "Không tên",
                         key.encrypt(nonce, body.pii.encode(), aad(tenant, i, kv)), nonce, kv))
            d = cur.fetchone()
            event(cur, c, i, tenant, "created")
            return d

    @app.delete("/docs/{doc_id}")
    def delete_doc(doc_id: int, request: Request):
        c = auth(request)
        with pool.connection() as conn, conn.cursor() as cur:
            d = load(cur, request, c, doc_id, "delete")
            cur.execute("DELETE FROM documents WHERE id=%s AND state='Draft'", (doc_id,))
            if cur.rowcount != 1:
                raise HTTPException(409, "Chỉ xóa được bản nháp")
            event(cur, c, doc_id, d["tenant_id"], "deleted", d["title"])
            return {"id": doc_id, "deleted": True}

    @app.put("/docs/{doc_id}/file")
    def put_file(doc_id: int, request: Request, data: bytes = Depends(upload)):
        c = auth(request)
        name = re.sub(r'[\x00-\x1f/\\\\"]', "_", unquote(request.headers.get("x-filename", ""))).strip()[-150:]
        ext = name.rsplit(".", 1)[-1].lower()
        if ext not in MAGIC or not data.startswith(MAGIC[ext]):
            raise HTTPException(415, "Chỉ nhận tệp PDF, DOCX, XLSX, PNG, JPG có nội dung đúng định dạng")
        with pool.connection() as conn, conn.cursor() as cur:
            d = load(cur, request, c, doc_id, "update")
            t = d["tenant_id"]
            cur.execute("UPDATE documents SET file_name=%s, file_size=%s, updated_at=now() WHERE id=%s AND state = ANY(%s)",
                        (name, len(data), doc_id, list(EDITABLE)))
            if cur.rowcount != 1:
                locked()
            kv, key = newest(cur, request, t)
            nonce = os.urandom(12)
            cur.execute("INSERT INTO document_files (doc_id, tenant_id, ct, nonce, key_version) VALUES (%s,%s,%s,%s,%s) ON CONFLICT (doc_id) "
                        "DO UPDATE SET ct=EXCLUDED.ct, nonce=EXCLUDED.nonce, key_version=EXCLUDED.key_version",
                        (doc_id, t, key.encrypt(nonce, data, file_aad(t, doc_id, kv)), nonce, kv))
            event(cur, c, doc_id, t, "file_uploaded", name)
            return {"id": doc_id, "file_name": name, "file_size": len(data)}

    @app.get("/docs/{doc_id}/file")
    def get_file(doc_id: int, request: Request):
        c = auth(request)
        with pool.connection() as conn, conn.cursor() as cur:
            d = load(cur, request, c, doc_id, "read_file", ", file_name")
            cur.execute("SELECT ct, nonce, key_version FROM document_files WHERE doc_id=%s", (doc_id,))
            f = cur.fetchone()
            if f is None:
                raise HTTPException(404, "Tài liệu chưa có tệp đính kèm")
            key = cipher(request, dek_row(cur, d["tenant_id"], f["key_version"]), f["key_version"])
            try:
                data = key.decrypt(f["nonce"], f["ct"], file_aad(d["tenant_id"], doc_id, f["key_version"]))
            except InvalidTag:
                raise HTTPException(500, "Tệp đã bị sửa hoặc hỏng, từ chối trả về: InvalidTag")
            event(cur, c, doc_id, d["tenant_id"], "file_downloaded")
        return Response(data, media_type="application/octet-stream", headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(d['file_name'])}", "X-Content-Type-Options": "nosniff"})

    @app.get("/docs/{doc_id}/history")
    def history(doc_id: int, request: Request):
        c = auth(request)
        with pool.connection() as conn, conn.cursor() as cur:
            load(cur, request, c, doc_id, "read")
            cur.execute("SELECT at, actor_name, action, detail FROM document_events WHERE doc_id=%s ORDER BY id DESC LIMIT 100", (doc_id,))
            return {"items": cur.fetchall()}

    @app.get("/docs")
    def list_docs(request: Request, limit: int = 50, offset: int = 0, state: str = "", q: str = "", view: str = "", sort: str = ""):
        c = auth(request)
        where, args = [], []
        if on("CHECK_TENANT"):
            where.append("tenant_id=%s")
            args.append(c.get("tenant_id"))
        roles = tokens.subject(c)["roles"]
        if on("CHECK_OWNERSHIP") and "manager" not in roles:  # cùng phạm vi với luật "read" trong document.rego
            if "partner" in roles:
                where.append("state='Approved'")
            elif "admin" in roles:
                where.append("state IN ('Approved','Rejected')")
            else:
                where.append("owner_sub=%s")
                args.append(c["sub"])
        if view == "mine":
            where.append("owner_sub=%s")
            args.append(c["sub"])
        elif view == "review":
            where.append("state='Submitted' AND owner_sub<>%s")
            args.append(c["sub"])
        if state:
            where.append("state=%s")
            args.append(state)
        if q:
            where.append("title ILIKE %s")
            args.append("%" + re.sub(r"([%_\\])", r"\\\1", q[:100]) + "%")
        cond = "WHERE " + " AND ".join(where) if where else ""
        with pool.connection() as conn, conn.cursor() as cur:
            tx(cur, c)
            cur.execute(f"SELECT {COLS}{MORE} FROM documents {cond} ORDER BY {'updated_at DESC NULLS LAST, ' if sort == 'new' else ''}id "
                        "LIMIT %s OFFSET %s", (*args, max(1, min(limit, 1000)), max(0, offset)))
            items = cur.fetchall()
            cur.execute(f"SELECT count(*) AS n FROM documents {cond}", args)
            return {"items": items, "total": cur.fetchone()["n"]}

    @app.get("/docs/{doc_id}")
    def get_doc(doc_id: int, request: Request):
        c = auth(request)
        with pool.connection() as conn, conn.cursor() as cur:
            return load(cur, request, c, doc_id, "read", MORE)

    @app.put("/docs/{doc_id}")
    def put_doc(doc_id: int, body: Edit, request: Request):
        c = auth(request)
        with pool.connection() as conn, conn.cursor() as cur:
            d = load(cur, request, c, doc_id, "update")
            title = body.title.strip() or d["title"]
            cur.execute("UPDATE documents SET title=%s, updated_at=now() WHERE id=%s AND state = ANY(%s)", (title, doc_id, list(EDITABLE)))
            if cur.rowcount != 1:
                locked()
            if body.pii is not None:
                kv, key = newest(cur, request, d["tenant_id"])
                nonce = os.urandom(12)
                cur.execute("UPDATE documents SET pii_ct=%s, pii_nonce=%s, key_version=%s WHERE id=%s",
                            (key.encrypt(nonce, body.pii.encode(), aad(d["tenant_id"], doc_id, kv)), nonce, kv, doc_id))
            event(cur, c, doc_id, d["tenant_id"], "updated")
            return {**d, "title": title}

    @app.get("/docs/{doc_id}/pii")
    def get_pii(doc_id: int, request: Request):
        c = auth(request)
        with pool.connection() as conn, conn.cursor() as cur:
            d = load(cur, request, c, doc_id, "read_pii", ", pii_ct, pii_nonce")
            wrapped = dek_row(cur, d["tenant_id"], d["key_version"])
            event(cur, c, doc_id, d["tenant_id"], "pii_viewed")
        note(request, key_version=f"dek{d['key_version']}/kek{wrapped.split(':')[1]}")
        try:
            pii = AESGCM(deks.unwrap(wrapped)).decrypt(
                d["pii_nonce"], d["pii_ct"], aad(d["tenant_id"], d["id"], d["key_version"])).decode()
        except VaultDown:
            raise HTTPException(503, "KMS không sẵn sàng, từ chối giải mã PII")
        except (VaultDenied, InvalidTag) as e:
            raise HTTPException(500, f"Không giải mã được: {type(e).__name__}")
        note(request, pii=pii)  # LOG_REDACT bật thì trường này bị allow-list loại bỏ
        return {"id": doc_id, "pii": pii}

    # --- Chỉ cho dịch vụ nội bộ; Kong không định tuyến /internal ---
    @app.get("/internal/docs/{doc_id}/meta")
    def meta(doc_id: int, request: Request):
        c = auth(request, internal=True)
        with pool.connection() as conn, conn.cursor() as cur:
            return load(cur, request, c, doc_id, "read_meta")

    @app.patch("/internal/docs/{doc_id}/state")
    def set_state(doc_id: int, body: State, request: Request):
        c = auth(request, internal=True)
        with pool.connection() as conn, conn.cursor() as cur:
            d = load(cur, request, c, doc_id, f"set_state:{body.new}")
            cur.execute("UPDATE documents SET state=%s, updated_at=now() WHERE id=%s AND state=%s RETURNING id, state",
                        (body.new, doc_id, body.expected))
            r = cur.fetchone()
            if r is None:
                raise HTTPException(409, "Trạng thái đã đổi")
            event(cur, c, doc_id, d["tenant_id"], EVENTS.get(body.new, body.new), body.note)
        return r

    @app.get("/internal/docs/{doc_id}/exists")
    def exists(doc_id: int, tenant: str, request: Request):
        # Không có người dùng: ủy quyền theo danh tính workload trong cert mTLS.
        if on("MTLS_INTERNAL") and request.scope.get("peer") != "webhook-receiver":
            raise HTTPException(403, "Chỉ webhook-receiver")
        with pool.connection() as conn, conn.cursor() as cur:
            tx(cur, {"tenant_id": tenant})
            cur.execute("SELECT 1 FROM documents WHERE id=%s AND tenant_id=%s", (doc_id, tenant))
            return {"exists": cur.fetchone() is not None}
    return app


def selfcheck():
    """A8: giải mã toàn bộ PII bằng chính danh tính của Document API, in số thành công/thất bại."""
    import json
    from common.workload import Workload
    w = Workload("document-api")
    ok = bad = 0
    versions, errors, deks = {}, set(), {}
    with psycopg.connect(dsn(), row_factory=dict_row) as conn, conn.cursor() as cur:
        for t in ("tenant-a", "tenant-b", "tenant-c"):
            cur.execute("SELECT set_config('app.tenant_id', %s, false)", (t,))
            cur.execute("SELECT id, tenant_id, key_version, pii_ct, pii_nonce FROM documents WHERE tenant_id=%s", (t,))
            for d in cur.fetchall():
                wrapped = dek_row(cur, t, d["key_version"])
                try:
                    if wrapped not in deks:
                        deks[wrapped] = base64.b64decode(w.vault.call(
                            "POST", f"transit/decrypt/{KEK}", {"ciphertext": wrapped})["data"]["plaintext"])
                    AESGCM(deks[wrapped]).decrypt(d["pii_nonce"], d["pii_ct"], aad(t, d["id"], d["key_version"]))
                    ok += 1
                except (VaultDenied, InvalidTag) as e:
                    bad += 1
                    errors.add(str(e)[:120])
                v = wrapped.split(":")[1]
                versions[v] = versions.get(v, 0) + 1
    print(json.dumps({"ok": ok, "bad": bad, "kek_versions": versions, "errors": sorted(errors)}))


if __name__ == "__main__":
    selfcheck()
