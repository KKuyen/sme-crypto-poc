"""A7 / L7: quét log tìm token, DEK, PII sinh ra trong lúc chạy test."""
import glob
import os
import re
import time

from common_admin import db
from lib import call, record, token
from vault_admin import Admin

JWT = re.compile(r"eyJ[\w-]{10,}\.eyJ[\w-]{10,}")


def test_scan():
    size = {p: os.path.getsize(p) for p in glob.glob("/logs/*.jsonl")}
    a, m = token("alice"), token("mai-manager", "approvals")
    r = call("GET", "/docs/1/pii", a)
    assert r.status_code == 200, r.text
    call("POST", "/approvals/2/approve", m)
    time.sleep(1.5)
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT dek_wrapped FROM tenant_deks")
        v = Admin()
        deks = [v("POST", "transit/decrypt/pii-kek", {"ciphertext": x["dek_wrapped"]})["data"]["plaintext"]
                for x in cur.fetchall()]
    hits = {"token": 0, "DEK": 0, "PII": 0}
    where = set()
    lines = 0
    for p in glob.glob("/logs/*.jsonl"):
        with open(p) as f:
            f.seek(size.get(p, 0))
            for line in f:
                lines += 1
                found = {"token": bool(JWT.search(line)) or a in line or m in line or "hvs." in line,
                         "DEK": any(d in line for d in deks), "PII": "CCCD-SYN-" in line}
                for k, x in found.items():
                    hits[k] += x
                if any(found.values()):
                    where.add(os.path.basename(p))
    record("A7", "L7", "grep token/DEK/PII", f"quét {lines} dòng log mới", "0 kết quả", sum(hits.values()) == 0 and lines > 0,
           ", ".join(f"{k}={n}" for k, n in hits.items()), "", " ".join(sorted(where)), r.cid)
