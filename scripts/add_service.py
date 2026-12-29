"""Onboarding một workload mới, phần trong Vault: role PKI, policy tối thiểu, AppRole; rồi thử đăng nhập và xin cert.

Dùng: python scripts/add_service.py <ten-dich-vu>            tạo và kiểm
      python scripts/add_service.py <ten-dich-vu> --remove   gỡ
Workload mới mặc định KHÔNG có quyền giải mã (transit/decrypt). Phần còn lại là sửa cấu hình, xem docs/runbook.md."""
import re
import ssl
import sys

import httpx

from vault_admin import Admin

NEXT = """Việc còn lại (sửa cấu hình rồi make up):
  1. vault/init.py: thêm tên dịch vụ vào POLICIES để lần dựng lại vẫn có.
  2. docker-compose.yml: thêm khối dịch vụ, volume cred-<ten>:/creds và gắn volume đó vào vault-init.
  3. Bên nhận: thêm tên vào ALLOWED_CALLERS của dịch vụ mà workload này được gọi.
  4. manifests/controls.yaml: khai kênh mới (channels) để ontology kiểm L9."""


def add(v, n):
    v("POST", f"pki/roles/{n}", {"allowed_domains": [n], "allow_bare_domains": True, "allow_subdomains": False,
                                 "allow_localhost": False, "allow_ip_sans": False, "key_type": "ec", "key_bits": 256,
                                 "max_ttl": "24h", "ttl": "24h", "server_flag": True, "client_flag": True})
    v("PUT", f"sys/policies/acl/{n}", {"policy": f'path "pki/issue/{n}" {{ capabilities = ["update"] }}'})
    v("POST", f"auth/approle/role/{n}", {"token_policies": [n], "token_ttl": "1h", "token_max_ttl": "4h"})
    role = v("GET", f"auth/approle/role/{n}/role-id")["data"]["role_id"]
    sid = v("POST", f"auth/approle/role/{n}/secret-id")["data"]
    # Kiểm bằng đúng danh tính mới: đăng nhập, xin cert, thử giải mã (phải bị từ chối).
    with httpx.Client(base_url="https://vault:8200/v1/", verify=ssl.create_default_context(cafile="/pki/ca.pem"), timeout=10) as c:
        tok = c.post("auth/approle/login", json={"role_id": role, "secret_id": sid["secret_id"]}).json()["auth"]["client_token"]
        h = {"X-Vault-Token": tok}
        cert = c.post(f"pki/issue/{n}", headers=h, json={"common_name": n, "ttl": "5m"})
        dec = c.post("transit/decrypt/pii-kek", headers=h, json={"ciphertext": "vault:v1:AAAA"})
    v("POST", f"auth/approle/role/{n}/secret-id-accessor/destroy", {"secret_id_accessor": sid["secret_id_accessor"]})
    return {"cert": cert.status_code, "decrypt": dec.status_code}


def remove(v, n):
    for p in (f"auth/approle/role/{n}", f"sys/policies/acl/{n}", f"pki/roles/{n}"):
        v("DELETE", p, ok=(404,))


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a or not re.fullmatch(r"[a-z][a-z0-9-]{2,30}", a[0]):
        raise SystemExit("Dùng: make add-service S=ten-dich-vu")
    if a[1:] == ["--remove"]:
        remove(Admin(), a[0])
        print(f"Đã gỡ {a[0]} khỏi Vault")
    else:
        r = add(Admin(), a[0])
        print(f"Vault: role PKI, policy và AppRole cho {a[0]} đã tạo. Xin cert: {r['cert']} (cần 200). Thử giải mã PII: {r['decrypt']} (cần 403).")
        print(NEXT)
        sys.exit(r != {"cert": 200, "decrypt": 403})
