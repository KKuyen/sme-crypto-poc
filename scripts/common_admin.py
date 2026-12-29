"""Tiện ích vận hành dùng chung: kết nối DB quyền quản trị, Keycloak Admin API."""
import os
import time

import httpx
import psycopg
from psycopg.rows import dict_row

KC = "http://keycloak:8080"


def db():
    return psycopg.connect(f"host=postgres dbname=sme user=postgres password={os.environ['POSTGRES_PASSWORD']} "
                           "sslmode=verify-full sslrootcert=/pki/ca.pem", row_factory=dict_row, autocommit=True)


class Keycloak:
    def __init__(self):
        self.c = httpx.Client(base_url=KC, headers={"Host": "localhost:8080"}, timeout=20)
        r = self.c.post("/realms/master/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "admin-cli", "username": "admin",
            "password": os.environ["KEYCLOAK_ADMIN_PASSWORD"]})
        r.raise_for_status()
        self.c.headers["Authorization"] = "Bearer " + r.json()["access_token"]

    def __call__(self, method, path, **kw):
        r = self.c.request(method, "/admin/realms/sme" + path, **kw)
        r.raise_for_status()
        return r.json() if r.content else None


def wait(fn, timeout=30, every=0.3):
    """Trả về số giây chờ; ném TimeoutError nếu quá hạn."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if fn():
                return time.time() - t0
        except Exception:
            pass
        time.sleep(every)
    raise TimeoutError(f"quá {timeout}s")
