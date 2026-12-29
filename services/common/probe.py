"""Chạy bên trong container của một dịch vụ (docker exec) để thử với ĐÚNG danh tính của nó.

Dùng cho test: "Approval API gọi transit/decrypt", "Webhook receiver phát lại token bị lộ"...
Đầu vào JSON từ stdin, đầu ra JSON ra stdout.
"""
import json
import os
import sys
import tempfile
import time

os.environ["CERT_DIR"] = tempfile.mkdtemp(prefix="probe-", dir="/tmp")

from .workload import VaultDenied, VaultDown, Workload  # noqa: E402

NAMES = {"document_api.main": "document-api", "approval_api.main": "approval-api",
         "webhook_receiver.main": "webhook-receiver"}


def me():
    cmd = open("/proc/1/cmdline").read()
    return next(n for m, n in NAMES.items() if m in cmd)


def main():
    a = json.load(sys.stdin)
    w = Workload(me())
    op = a["op"]
    if op == "vault":
        try:
            return {"status": 200, "data": w.vault.call(a["method"], a["path"], a.get("body"))}
        except VaultDenied as e:
            return {"status": 403, "error": str(e)}
        except VaultDown as e:
            return {"status": 503, "error": str(e)}
    if op == "sql":  # truy vấn quên WHERE tenant_id, bằng đúng tài khoản DB của dịch vụ
        import psycopg
        from document_api.main import dsn, on
        with psycopg.connect(dsn()) as c, c.cursor() as cur:
            if on("USE_RLS"):
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (a["tenant"],))
            cur.execute("SELECT count(*) FROM documents WHERE tenant_id <> %s", (a["tenant"],))
            n = cur.fetchone()[0]
            cur.execute("SELECT current_user, (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user)")
            return {"foreign_rows": n, "user": (r := cur.fetchone())[0], "bypass_rls": r[1]}
    w.start()
    if op == "exchange":
        from approval_api.main import exchange
        return {"token": exchange(w.client(), a["token"])}
    if op == "http":
        try:
            r = w.client().request(a["method"], a["url"], headers=a.get("headers"), json=a.get("json"))
            return {"status": r.status_code, "body": r.text[:2000]}
        except Exception as e:
            return {"status": 0, "error": f"{type(e).__name__}: {e}"[:300]}
    if op == "bench":  # đo độ trễ qua mTLS, không qua Kong
        if a.get("exchange"):  # token phải gắn với cert của chính tiến trình này
            from approval_api.main import exchange
            a["headers"] = {"Authorization": "Bearer " + exchange(w.client(), a["exchange"])}
        out = []
        for i in range(a["n"] + a.get("warmup", 20)):
            t = time.perf_counter()
            r = w.client().get(a["url"], headers=a["headers"])
            dt = (time.perf_counter() - t) * 1000
            if r.status_code != 200:
                return {"error": f"{r.status_code} {r.text[:200]}"}
            if i >= a.get("warmup", 20):
                out.append(round(dt, 3))
        return {"ms": out}
    raise SystemExit("op lạ")


if __name__ == "__main__":
    print(json.dumps(main()))
