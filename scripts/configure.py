"""Chạy mỗi lần đổi chế độ: seed dữ liệu tổng hợp (một lần) và đặt cấu hình DB/Keycloak theo cờ."""
import base64
import os
import random
import sys

sys.path[:0] = ["/repo/scripts", "/repo/services", "/repo/keycloak"]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from common.flags import on  # noqa: E402
from common_admin import Keycloak, db  # noqa: E402
from gen_realm import PORTAL, TENANTS, uid, users  # noqa: E402
from vault_admin import Admin  # noqa: E402

N_DOCS = 1000
STATES = ["Draft", "Submitted", "Approved", "Rejected"]


def pii(i):
    return f"CCCD-SYN-{i:06d};SDT-SYN-09{i:08d}"


def plan():
    """Tất định: id -> (tenant, chủ, trạng thái). doc 1..4 của alice, 5..8 của bob, 9..12 của carol."""
    rnd = random.Random(2205)
    by_t = {t: [u for u, ut, r in users() if ut == t and r in ("user", "manager")] for t in TENANTS}
    out = []
    for i in range(1, N_DOCS + 1):
        if i <= 12:
            t = TENANTS[(i - 1) // 4]
            who = {"tenant-a": "alice", "tenant-b": "bob", "tenant-c": "carol"}[t]
            out.append((i, t, uid(who), STATES[(i - 1) % 4]))
        else:
            t = TENANTS[i % 3]
            out.append((i, t, uid(rnd.choice(by_t[t])), STATES[rnd.randrange(4)]))
    return out


def seed(cur, v):
    for t in TENANTS:
        cur.execute("INSERT INTO tenants VALUES (%s) ON CONFLICT DO NOTHING", (t,))
    deks = {}
    for t in TENANTS:
        d = v("POST", "transit/datakey/plaintext/pii-kek", {"bits": 256})["data"]
        deks[t] = AESGCM(base64.b64decode(d["plaintext"]))
        cur.execute("INSERT INTO tenant_deks VALUES (%s, 1, %s)", (t, d["ciphertext"]))
    rows = []
    for i, t, owner, st in plan():
        nonce = os.urandom(12)
        rows.append((i, t, owner, f"Hợp đồng {t} số {i}", st,
                     deks[t].encrypt(nonce, pii(i).encode(), f"{t}|{i}|1".encode()), nonce, 1))
    cur.executemany("INSERT INTO documents (id, tenant_id, owner_sub, title, state, pii_ct, pii_nonce, key_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", rows)
    print(f"configure: đã seed {len(rows)} tài liệu, {len(TENANTS)} tenant")


if __name__ == "__main__":
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM documents")
        if cur.fetchone()["n"] == 0:
            with conn.transaction():
                seed(cur, Admin())
        cur.execute(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_schema.sql")).read())
        cur.executemany("UPDATE documents SET owner_name=%s WHERE owner_sub=%s AND owner_name IS NULL", [(u, uid(u)) for u, _, _ in users()])
        # Baseline nối DB bằng superuser (bỏ qua RLS); mitigated khóa hẳn tài khoản đó.
        cur.execute(f"ALTER ROLE app_super {'NOLOGIN' if on('USE_RLS') else 'LOGIN'}")
    kc = Keycloak()
    kc("PUT", "", json={"bruteForceProtected": on("RATE_LIMIT")})
    if not kc("GET", "/clients?clientId=docs-portal"):
        kc("POST", "/clients", json=PORTAL)
        c = kc("GET", "/clients?clientId=docs-portal")[0]["id"]
        kc("POST", f"/clients/{c}/scope-mappings/realm", json=[kc("GET", f"/roles/{r}") for r in ("user", "manager", "admin", "partner")])
    print("configure: xong")
