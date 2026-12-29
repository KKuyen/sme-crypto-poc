"""A10 / L9: container lạ (chính container tools) gọi thẳng Document API nội bộ."""
import os
import ssl
import tempfile
import time

import httpx
import pytest

from lib import doc_scheme, record, token
from vault_admin import Admin


def cert(name, ttl):
    d = Admin()("POST", f"pki/issue/{name}", {"common_name": name, "ttl": ttl})["data"]
    f = tempfile.NamedTemporaryFile("w", delete=False)
    f.write("\n".join([d["private_key"], d["certificate"], *d["ca_chain"]]) + "\n")
    f.close()
    return f.name


@pytest.mark.parametrize("case", ["không có cert", "cert hợp lệ nhưng SAN ngoài allow-list", "cert hết hạn"])
def test_rogue(case):
    ctx = ssl.create_default_context(cafile="/pki/ca.pem")
    if case != "không có cert":
        p = cert("batch-report", "1h") if "SAN" in case else cert("approval-api", "2s")
        ctx.load_cert_chain(p)
        os.remove(p)
        if "hết hạn" in case:
            time.sleep(3)
    try:
        r = httpx.get(f"{doc_scheme()}://document-api:8001/docs/1", verify=ctx,
                      headers={"Authorization": f"Bearer {token('alice')}"})
        status, ev = r.status_code, r.text[:100]
    except httpx.TransportError as e:
        status, ev = 0, f"{type(e).__name__}: {e}"[:160]
    record("A10", "L9", case, f"GET {doc_scheme()}://document-api:8001/docs/1 từ container lạ", "kết nối bị từ chối",
           status == 0, "gọi được" if status == 200 else "bị ngắt khi bắt tay", status, ev)
